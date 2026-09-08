"""Configuration management for cvemining."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional
from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import Field


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(".env", str(Path(__file__).resolve().parent.parent.parent / ".env")),
        env_file_encoding="utf-8",
        extra="ignore"
    )

    # Base paths
    root_dir: Path = Field(default_factory=lambda: Path(__file__).resolve().parent.parent.parent)
    data_dir: Optional[Path] = Field(default=None)

    # LLM Settings (OpenAI-compatible)
    openai_api_key: Optional[str] = Field(default=None, alias="OPENAI_API_KEY")
    openai_base_url: str = Field(default="https://api.openai.com/v1", alias="OPENAI_BASE_URL")
    llm_model: str = Field(default="gpt-4o-mini", alias="LLM_MODEL")
    llm_temperature: float = Field(default=0.0, alias="LLM_TEMPERATURE")

    # Embedding Settings (Can be configured independently from LLM endpoint)
    embedding_api_key: Optional[str] = Field(default=None, alias="EMBEDDING_API_KEY")
    embedding_base_url: Optional[str] = Field(default=None, alias="EMBEDDING_BASE_URL")
    embedding_model: str = Field(default="text-embedding-3-small", alias="EMBEDDING_MODEL")

    @property
    def effective_embedding_api_key(self) -> Optional[str]:
        return self.embedding_api_key or self.openai_api_key

    @property
    def effective_embedding_base_url(self) -> str:
        return self.embedding_base_url or self.openai_base_url

    # Vector Database Settings ("qdrant", "chroma", or "local")
    vector_db_type: str = Field(default="qdrant", alias="VECTOR_DB_TYPE")

    # Qdrant Settings
    qdrant_url: Optional[str] = Field(default="http://localhost:6333", alias="QDRANT_URL")
    qdrant_api_key: Optional[str] = Field(default=None, alias="QDRANT_API_KEY")
    qdrant_collection_name: str = Field(default="agent_radar_cves", alias="QDRANT_COLLECTION_NAME")

    # ChromaDB Settings
    chroma_persist_dir: Optional[Path] = Field(default=None, alias="CHROMA_PERSIST_DIR")
    chroma_collection_name: str = Field(default="llm_agent_cves", alias="CHROMA_COLLECTION_NAME")

    # Data Source Credentials
    github_token: Optional[str] = Field(default=None, alias="GITHUB_TOKEN")
    nvd_api_key: Optional[str] = Field(default=None, alias="NVD_API_KEY")

    def model_post_init(self, __context: Any) -> None:
        if self.data_dir is None:
            self.data_dir = self.root_dir / "data"
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.knowledge_base_dir.mkdir(parents=True, exist_ok=True)
        self.vector_store_dir.mkdir(parents=True, exist_ok=True)

    @property
    def config_dir(self) -> Path:
        return self.root_dir / "config"

    @property
    def knowledge_base_dir(self) -> Path:
        return self.data_dir / "knowledge_base"

    @property
    def vector_store_dir(self) -> Path:
        return self.data_dir / "vector_store"

    @property
    def db_path(self) -> Path:
        return self.data_dir / "cve.db"

    def load_packages_whitelist(self) -> Dict[str, Any]:
        pkg_file = self.config_dir / "packages.json"
        if pkg_file.exists():
            with open(pkg_file, "r", encoding="utf-8") as f:
                return json.load(f)
        return {"frameworks": [], "platforms": [], "orchestration_and_rag": []}

    def load_keywords_config(self) -> Dict[str, List[str]]:
        kw_file = self.config_dir / "keywords.json"
        if kw_file.exists():
            with open(kw_file, "r", encoding="utf-8") as f:
                return json.load(f)
        return {
            "positive_keywords": [],
            "negative_keywords": [],
            "agent_cwe_interest": []
        }


settings = Settings()
