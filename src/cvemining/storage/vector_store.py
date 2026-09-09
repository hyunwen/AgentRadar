"""Vector Store interface with ChromaDB and resilient offline fallback."""

from __future__ import annotations

import json
import math
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import uuid
from ..config import settings
from ..models.cve import AggregatedCVE

try:
    from qdrant_client import QdrantClient
    from qdrant_client.models import Distance, VectorParams, PointStruct, Filter, FieldCondition, MatchValue
    HAS_QDRANT = True
except ImportError:
    HAS_QDRANT = False

try:
    import chromadb
    from chromadb.config import Settings as ChromaSettings
    HAS_CHROMADB = True
except ImportError:
    HAS_CHROMADB = False

try:
    from openai import OpenAI
    HAS_OPENAI = True
except ImportError:
    HAS_OPENAI = False


class SimpleLocalVectorIndex:
    """Lightweight pure-python fallback vector and text index stored in JSON."""

    def __init__(self, index_path: Path):
        self.index_path = index_path
        self.documents: Dict[str, Dict[str, Any]] = {}
        self._load()

    def _load(self) -> None:
        if self.index_path.exists():
            try:
                with open(self.index_path, "r", encoding="utf-8") as f:
                    self.documents = json.load(f)
            except Exception:
                self.documents = {}

    def _save(self) -> None:
        self.index_path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.index_path, "w", encoding="utf-8") as f:
            json.dump(self.documents, f, ensure_ascii=False, indent=2)

    def _tokenize(self, text: str) -> List[str]:
        words = re.findall(r"\b\w+\b", text.lower())
        return words

    def _compute_vector(self, text: str) -> Dict[str, float]:
        tokens = self._tokenize(text)
        if not tokens:
            return {}
        tf: Dict[str, float] = {}
        for t in tokens:
            tf[t] = tf.get(t, 0.0) + 1.0
        # Normalize
        norm = math.sqrt(sum(v * v for v in tf.values()))
        if norm > 0:
            for k in tf:
                tf[k] /= norm
        return tf

    def _cosine_sim(self, v1: Dict[str, float], v2: Dict[str, float]) -> float:
        score = 0.0
        for k, val in v1.items():
            if k in v2:
                score += val * v2[k]
        return score

    def add(self, doc_id: str, text: str, metadata: Dict[str, Any], vector: Optional[List[float]] = None, auto_save: bool = True) -> None:
        tf_vec = self._compute_vector(text)
        self.documents[doc_id] = {
            "text": text,
            "metadata": metadata,
            "tf_vector": tf_vec,
            "dense_vector": vector
        }
        if auto_save:
            self._save()

    def query(self, query_text: str, top_k: int = 5, framework: Optional[str] = None, min_score: float = 0.1) -> List[Dict[str, Any]]:
        query_vec = self._compute_vector(query_text)
        scores: List[Tuple[float, str, Dict[str, Any]]] = []

        for doc_id, doc in self.documents.items():
            meta = doc.get("metadata", {})
            if framework and meta.get("framework", "").lower() != framework.lower():
                continue
            sim = self._cosine_sim(query_vec, doc.get("tf_vector", {}))
            if sim >= min_score:
                scores.append((sim, doc_id, doc))

        scores.sort(key=lambda x: x[0], reverse=True)
        results = []
        for sim, doc_id, doc in scores[:top_k]:
            results.append({
                "id": doc_id,
                "score": round(sim, 4),
                "text": doc["text"],
                "metadata": doc["metadata"]
            })
        return results


class VectorStore:
    """Multi-backend Vector Store supporting Qdrant, ChromaDB, and resilient local JSON index."""

    def __init__(
        self,
        persist_dir: Optional[Path] = None,
        backend: Optional[str] = None,
        qdrant_client: Optional[Any] = None
    ):
        self.persist_dir = persist_dir or settings.vector_store_dir
        self.persist_dir.mkdir(parents=True, exist_ok=True)
        self.backend = (backend or settings.vector_db_type).lower()
        self._openai_client = None
        self._use_qdrant = False
        self._use_chroma = False

        if settings.effective_embedding_api_key and HAS_OPENAI and OpenAI is not None:
            self._openai_client = OpenAI(
                api_key=settings.effective_embedding_api_key,
                base_url=settings.effective_embedding_base_url
            )

        # Initialize Qdrant if selected or if a custom client is injected
        if qdrant_client is not None:
            self.qdrant_client = qdrant_client
            self.qdrant_collection_name = settings.qdrant_collection_name
            self._use_qdrant = True
        elif self.backend == "qdrant" and HAS_QDRANT:
            try:
                self.qdrant_client = QdrantClient(
                    url=settings.qdrant_url,
                    api_key=settings.qdrant_api_key,
                    timeout=1.0,
                    check_compatibility=False
                )
                # Quick health check - if Qdrant is not running, gracefully disable it
                self.qdrant_client.get_collections()
                self.qdrant_collection_name = settings.qdrant_collection_name
                self._use_qdrant = True
            except Exception:
                self._use_qdrant = False
                self.qdrant_client = None

        # Initialize ChromaDB if selected
        if self.backend == "chroma" and HAS_CHROMADB:
            try:
                chroma_path = settings.chroma_persist_dir or self.persist_dir
                chroma_path.mkdir(parents=True, exist_ok=True)
                self.chroma_client = chromadb.PersistentClient(path=str(chroma_path))
                self.chroma_collection = self.chroma_client.get_or_create_collection(
                    name=settings.chroma_collection_name,
                    metadata={"description": "LLM Agent CVE knowledge base embeddings"}
                )
                self._use_chroma = True
            except Exception:
                self._use_chroma = False

        self.fallback_index = SimpleLocalVectorIndex(self.persist_dir / "index_fallback.json")

    @property
    def active_backend_name(self) -> str:
        """Returns human-readable name of the currently active vector backend."""
        if self._use_qdrant:
            return f"Qdrant ({settings.qdrant_url})"
        elif self._use_chroma:
            return f"ChromaDB ({settings.chroma_persist_dir or self.persist_dir})"
        else:
            return f"Local JSON Index (Fallback)"

    def _get_embedding(self, text: str) -> Optional[List[float]]:
        if not self._openai_client:
            return None
        try:
            resp = self._openai_client.embeddings.create(
                model=settings.embedding_model,
                input=[text]
            )
            return resp.data[0].embedding
        except Exception:
            return None

    def _ensure_qdrant_collection(self, dim: int = 1536) -> bool:
        if not self._use_qdrant or not hasattr(self, "qdrant_client") or not self.qdrant_client:
            return False
        try:
            if not self.qdrant_client.collection_exists(self.qdrant_collection_name):
                self.qdrant_client.create_collection(
                    collection_name=self.qdrant_collection_name,
                    vectors_config=VectorParams(size=dim, distance=Distance.COSINE)
                )
            return True
        except Exception:
            return False

    def _build_doc_text(self, cve: AggregatedCVE) -> str:
        parts = [
            f"CVE ID: {cve.cve_id}",
            f"Title: {cve.title}",
            f"Framework: {cve.framework}",
            f"Package: {cve.package_name}",
            f"Severity: {cve.severity} (CVSS: {cve.cvss_score or 'N/A'})",
            f"Description: {cve.description}",
        ]
        if cve.classification:
            parts.extend([
                f"Category: {cve.classification.vulnerability_category}",
                f"Attack Vector: {cve.classification.attack_vector}",
                f"Root Cause: {cve.classification.root_cause_summary}",
                f"Mitigation: {cve.classification.remediation_advice}"
            ])
        return "\n".join(parts)

    def add_cve(self, cve: AggregatedCVE, save_fallback: bool = True) -> None:
        """Embed and upsert a CVE into the vector store."""
        doc_text = self._build_doc_text(cve)
        metadata = {
            "cve_id": cve.cve_id,
            "title": cve.title,
            "framework": cve.framework,
            "package_name": cve.package_name,
            "severity": cve.severity,
            "cvss_score": float(cve.cvss_score or 0.0),
            "category": cve.classification.vulnerability_category if cve.classification else "Unclassified",
            "published_at": cve.published_at or "",
            "markdown_path": cve.markdown_path or "",
            "text": doc_text
        }

        dense_vec = self._get_embedding(doc_text)

        # 1. Upsert into Qdrant
        if self._use_qdrant and dense_vec and hasattr(self, "qdrant_client") and self.qdrant_client:
            try:
                if self._ensure_qdrant_collection(dim=len(dense_vec)):
                    point_id = str(uuid.uuid5(uuid.NAMESPACE_DNS, cve.cve_id))
                    point = PointStruct(
                        id=point_id,
                        vector=dense_vec,
                        payload=metadata
                    )
                    self.qdrant_client.upsert(
                        collection_name=self.qdrant_collection_name,
                        points=[point]
                    )
            except Exception:
                pass

        # 2. Upsert into ChromaDB
        if self._use_chroma and hasattr(self, "chroma_collection") and self.chroma_collection:
            try:
                kwargs: Dict[str, Any] = {
                    "ids": [cve.cve_id],
                    "documents": [doc_text],
                    "metadatas": [metadata]
                }
                if dense_vec:
                    kwargs["embeddings"] = [dense_vec]
                self.chroma_collection.upsert(**kwargs)
            except Exception:
                pass

        # 3. Also populate fallback index for robust zero-dependency redundancy
        self.fallback_index.add(cve.cve_id, doc_text, metadata, dense_vec, auto_save=save_fallback)

    def add_cves(self, cves: List[AggregatedCVE]) -> None:
        """Batch add CVEs."""
        for cve in cves:
            self.add_cve(cve, save_fallback=False)
        self.fallback_index._save()

    def search(
        self,
        query: str,
        limit: int = 5,
        framework: Optional[str] = None,
        min_score: float = 0.1
    ) -> List[Dict[str, Any]]:
        """Semantic search against CVE knowledge base."""
        dense_vec = self._get_embedding(query)

        # 1. Try Qdrant if available and query embedding generated
        if self._use_qdrant and dense_vec:
            try:
                q_filter = None
                if framework:
                    q_filter = Filter(
                        must=[
                            FieldCondition(key="framework", match=MatchValue(value=framework))
                        ]
                    )

                if hasattr(self.qdrant_client, "query_points"):
                    res = self.qdrant_client.query_points(
                        collection_name=self.qdrant_collection_name,
                        query=dense_vec,
                        limit=limit,
                        query_filter=q_filter
                    )
                    points = res.points
                else:
                    points = self.qdrant_client.search(
                        collection_name=self.qdrant_collection_name,
                        query_vector=dense_vec,
                        limit=limit,
                        query_filter=q_filter
                    )

                if points:
                    results = []
                    for p in points:
                        score = round(float(p.score), 4)
                        if score >= min_score:
                            results.append({
                                "id": p.payload.get("cve_id", str(p.id)),
                                "score": score,
                                "text": p.payload.get("text", ""),
                                "metadata": p.payload
                            })
                    return results
            except Exception:
                pass

        # 2. Try ChromaDB if enabled
        if self._use_chroma:
            try:
                where_filter = {}
                if framework:
                    where_filter = {"framework": framework}

                query_kwargs: Dict[str, Any] = {
                    "n_results": limit,
                    "where": where_filter if where_filter else None
                }
                if dense_vec:
                    query_kwargs["query_embeddings"] = [dense_vec]
                else:
                    query_kwargs["query_texts"] = [query]

                res = self.chroma_collection.query(**query_kwargs)
                results = []
                if res and res.get("ids") and res["ids"][0]:
                    for i, doc_id in enumerate(res["ids"][0]):
                        dist = res["distances"][0][i] if res.get("distances") else 0.0
                        score = round(1.0 - (dist if dist <= 1.0 else 1.0), 4)
                        if score >= min_score:
                            meta = res["metadatas"][0][i] if res.get("metadatas") else {}
                            doc = res["documents"][0][i] if res.get("documents") else ""
                            results.append({
                                "id": doc_id,
                                "score": score,
                                "text": doc,
                                "metadata": meta
                            })
                    return results
            except Exception:
                pass

        # 3. Fallback search (TF-IDF cosine similarity)
        return self.fallback_index.query(query, top_k=limit, framework=framework, min_score=min_score)
