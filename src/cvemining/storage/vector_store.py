"""Vector Store interface with ChromaDB and resilient offline fallback."""

from __future__ import annotations

import json
import math
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ..config import settings
from ..models.cve import AggregatedCVE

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

    def add(self, doc_id: str, text: str, metadata: Dict[str, Any], vector: Optional[List[float]] = None) -> None:
        tf_vec = self._compute_vector(text)
        self.documents[doc_id] = {
            "text": text,
            "metadata": metadata,
            "tf_vector": tf_vec,
            "dense_vector": vector
        }
        self._save()

    def query(self, query_text: str, top_k: int = 5, framework: Optional[str] = None) -> List[Dict[str, Any]]:
        query_vec = self._compute_vector(query_text)
        scores: List[Tuple[float, str, Dict[str, Any]]] = []

        for doc_id, doc in self.documents.items():
            meta = doc.get("metadata", {})
            if framework and meta.get("framework", "").lower() != framework.lower():
                continue
            sim = self._cosine_sim(query_vec, doc.get("tf_vector", {}))
            if sim > 0:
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
    """Hybrid Vector Store using ChromaDB when available, or SimpleLocalVectorIndex."""

    def __init__(self, persist_dir: Optional[Path] = None):
        self.persist_dir = persist_dir or settings.vector_store_dir
        self.persist_dir.mkdir(parents=True, exist_ok=True)
        self.collection_name = "llm_agent_cves"
        self._openai_client = None
        self._use_chroma = False

        if settings.effective_embedding_api_key and HAS_OPENAI and OpenAI is not None:
            self._openai_client = OpenAI(
                api_key=settings.effective_embedding_api_key,
                base_url=settings.effective_embedding_base_url
            )

        if HAS_CHROMADB:
            try:
                self.chroma_client = chromadb.PersistentClient(path=str(self.persist_dir))
                self.collection = self.chroma_client.get_or_create_collection(
                    name=self.collection_name,
                    metadata={"description": "LLM Agent CVE knowledge base embeddings"}
                )
                self._use_chroma = True
            except Exception:
                self._use_chroma = False

        self.fallback_index = SimpleLocalVectorIndex(self.persist_dir / "index_fallback.json")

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

    def add_cve(self, cve: AggregatedCVE) -> None:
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
            "markdown_path": cve.markdown_path or ""
        }

        dense_vec = self._get_embedding(doc_text)

        if self._use_chroma:
            kwargs: Dict[str, Any] = {
                "ids": [cve.cve_id],
                "documents": [doc_text],
                "metadatas": [metadata]
            }
            if dense_vec:
                kwargs["embeddings"] = [dense_vec]
            self.collection.upsert(**kwargs)

        # Also populate fallback index for robust redundancy
        self.fallback_index.add(cve.cve_id, doc_text, metadata, dense_vec)

    def add_cves(self, cves: List[AggregatedCVE]) -> None:
        """Batch add CVEs."""
        for cve in cves:
            self.add_cve(cve)

    def search(
        self,
        query: str,
        limit: int = 5,
        framework: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """Semantic search against CVE knowledge base."""
        if self._use_chroma:
            query_vec = self._get_embedding(query)
            where_filter = {}
            if framework:
                where_filter = {"framework": framework}

            query_kwargs: Dict[str, Any] = {
                "n_results": limit,
                "where": where_filter if where_filter else None
            }
            if query_vec:
                query_kwargs["query_embeddings"] = [query_vec]
            else:
                query_kwargs["query_texts"] = [query]

            try:
                res = self.collection.query(**query_kwargs)
                results = []
                if res and res.get("ids") and res["ids"][0]:
                    for i, doc_id in enumerate(res["ids"][0]):
                        meta = res["metadatas"][0][i] if res.get("metadatas") else {}
                        doc = res["documents"][0][i] if res.get("documents") else ""
                        dist = res["distances"][0][i] if res.get("distances") else 0.0
                        score = round(1.0 - (dist if dist <= 1.0 else 1.0), 4)
                        results.append({
                            "id": doc_id,
                            "score": score,
                            "text": doc,
                            "metadata": meta
                        })
                    return results
            except Exception:
                pass

        # Fallback search
        return self.fallback_index.query(query, top_k=limit, framework=framework)
