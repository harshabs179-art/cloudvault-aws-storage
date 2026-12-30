"""CloudVault AI Engine: Conversational Chat, RAG Document Q&A, PDF Tools & Storage Advisor."""

from __future__ import annotations

import hashlib
import io
import json
import math
import re
import urllib.error
import urllib.request
from collections import Counter
from typing import Any, Dict, List, Optional, Tuple

from config import Config
from database import has_indexed_chunks, list_document_chunks, replace_document_chunks

try:
    from pypdf import PdfReader  # type: ignore

    PYPDF_AVAILABLE = True
except ImportError:
    PdfReader = None
    PYPDF_AVAILABLE = False

_STOPWORDS = {
    "a", "an", "and", "are", "as", "at", "be", "by", "for", "from", "has", "have",
    "in", "is", "it", "its", "of", "on", "or", "that", "the", "this", "to", "was",
    "were", "will", "with", "what", "when", "where", "which", "who", "why", "how",
    "can", "could", "would", "should", "about", "explain", "tell", "me", "give",
    "find", "please", "document", "documents", "file", "files", "pdf", "my", "do",
    "does", "did", "there", "their", "them", "these", "those", "into", "over",
}

_LOCAL_EMBED_DIM = 96


# ---------------------------------------------------------------------------
# Document Text Extraction, Normalization, Chunking & Vector Embeddings
# ---------------------------------------------------------------------------
def _clean_page_text(raw_text: str) -> str:
    """Clean raw extracted PDF text while preserving section headings and sentence boundaries."""
    lines = [re.sub(r"\s+", " ", ln).strip() for ln in (raw_text or "").splitlines()]
    lines = [ln for ln in lines if ln]
    cleaned: List[str] = []
    for ln in lines:
        # Ensure headings/short title lines terminate cleanly so sentences don't concatenate awkwardly
        if not ln.endswith((".", "!", "?", ":", ";")) and len(ln) <= 95:
            cleaned.append(ln + ".")
        else:
            cleaned.append(ln)
    return "\n".join(cleaned)


def extract_document_pages(filename: str, mime_type: str, raw_bytes: bytes) -> List[Tuple[int, str]]:
    """Extract (page_number, text) pairs from an uploaded PDF or readable text/code file."""
    lower = (filename or "").lower()
    if lower.endswith(".pdf") or "pdf" in (mime_type or "").lower():
        if not PYPDF_AVAILABLE or PdfReader is None:
            return []
        try:
            reader = PdfReader(io.BytesIO(raw_bytes))
            pages: List[Tuple[int, str]] = []
            for idx, page in enumerate(reader.pages, start=1):
                raw_txt = (page.extract_text() or "").strip()
                txt = _clean_page_text(raw_txt)
                if txt:
                    pages.append((idx, txt))
            return pages
        except Exception:
            return []

    if (
        lower.endswith((".txt", ".md", ".csv", ".json", ".py", ".sql", ".log", ".xml", ".yaml", ".yml", ".html", ".css", ".js", ".rtf"))
        or (mime_type or "").startswith("text/")
    ):
        text = raw_bytes[:300_000].decode("utf-8", errors="replace").strip()
        if not text:
            return []
        chunk_size = 1500
        return [
            (i // chunk_size + 1, text[i:i + chunk_size])
            for i in range(0, len(text), chunk_size)
        ]
    return []


def _tokenize(text: str) -> List[str]:
    tokens = re.findall(r"[a-z0-9]+", (text or "").lower())
    return [t for t in tokens if len(t) > 1 and t not in _STOPWORDS]


def _split_sentences(text: str) -> List[str]:
    raw_lines = [ln.strip() for ln in (text or "").splitlines() if ln.strip()]
    sentences: List[str] = []
    for ln in raw_lines:
        parts = re.split(r"(?<=[.!?])\s+", ln)
        for p in parts:
            cleaned = p.strip()
            if len(cleaned) >= 10:
                sentences.append(cleaned)
    return sentences


def _chunk_pages(pages: List[Tuple[int, str]], target_chars: int = 420) -> List[Dict[str, Any]]:
    """Build page-aware overlapping text chunks suitable for RAG vector retrieval."""
    chunks: List[Dict[str, Any]] = []
    for page_num, page_text in pages:
        sents = _split_sentences(page_text)
        if not sents:
            continue
        buf: List[str] = []
        buf_len = 0
        for s in sents:
            if buf and buf_len + len(s) > target_chars:
                chunks.append({"page": page_num, "text": " ".join(buf)})
                # 1-sentence overlap for context continuity
                last = buf[-1]
                buf = [last, s] if len(last) < 220 else [s]
                buf_len = sum(len(x) for x in buf)
            else:
                buf.append(s)
                buf_len += len(s)
        if buf:
            chunks.append({"page": page_num, "text": " ".join(buf)})
    return chunks


def _local_dense_embedding(text: str, dim: int = _LOCAL_EMBED_DIM) -> List[float]:
    """Deterministic L2-normalized semantic feature hashing embedding (words + character trigrams)."""
    vec = [0.0] * dim
    words = _tokenize(text)
    for w in words:
        h = int(hashlib.blake2b(w.encode("utf-8"), digest_size=4).hexdigest(), 16)
        vec[h % dim] += 2.0
        if len(w) >= 3:
            for i in range(len(w) - 2):
                tri = w[i:i + 3]
                th = int(hashlib.blake2b(tri.encode("utf-8"), digest_size=4).hexdigest(), 16)
                vec[th % dim] += 0.65
    norm = math.sqrt(sum(v * v for v in vec))
    if norm > 0:
        vec = [round(v / norm, 5) for v in vec]
    return vec


def _call_external_embeddings(texts: List[str]) -> Optional[List[List[float]]]:
    if not Config.AI_API_KEY or not texts:
        return None
    endpoint = f"{Config.AI_API_BASE.rstrip('/')}/embeddings"
    payload = json.dumps({
        "model": Config.AI_EMBEDDING_MODEL,
        "input": texts[:32],
    }).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=payload,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {Config.AI_API_KEY}",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            body = json.loads(resp.read().decode("utf-8"))
        return [item["embedding"] for item in body.get("data", [])]
    except (urllib.error.URLError, KeyError, IndexError, ValueError, TimeoutError):
        return None


def _cosine_similarity(a: List[float], b: List[float]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0 or nb == 0:
        return 0.0
    return dot / (na * nb)


def ensure_documents_indexed(owner_id: str, documents: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Index user-owned S3 documents into chunked RAG vectors (cached per file + version)."""
    for doc in documents:
        fid = doc["file_id"]
        vid = doc.get("version_id", "") or ""
        if has_indexed_chunks(owner_id, fid, vid):
            continue
        pages = extract_document_pages(doc["file_name"], doc.get("mime_type", ""), doc["raw_bytes"])
        if not pages:
            continue
        raw_chunks = _chunk_pages(pages)
        if not raw_chunks:
            continue
        remote_embs = _call_external_embeddings([c["text"] for c in raw_chunks])
        indexed_payload = []
        for idx, ch in enumerate(raw_chunks):
            emb = (
                remote_embs[idx]
                if remote_embs and idx < len(remote_embs)
                else _local_dense_embedding(ch["text"])
            )
            indexed_payload.append({"page": ch["page"], "text": ch["text"], "embedding": emb})
        replace_document_chunks(fid, owner_id, vid, indexed_payload)

    file_ids = [d["file_id"] for d in documents]
    return list_document_chunks(owner_id, file_ids)


def _hybrid_rag_retrieve(query: str, chunks: List[Dict[str, Any]], top_k: int = 6) -> List[Tuple[float, Dict[str, Any]]]:
    """Hybrid Vector Cosine + BM25/TF-IDF retrieval over chunked user documents."""
    if not chunks:
        return []
    q_tokens = _tokenize(query)
    remote_q = _call_external_embeddings([query]) if Config.AI_API_KEY else None
    q_emb_remote = remote_q[0] if remote_q else None
    q_emb_local = _local_dense_embedding(query)

    total_docs = len(chunks)
    df: Counter[str] = Counter()
    chunk_tokens_list: List[List[str]] = []
    for c in chunks:
        toks = _tokenize(c["text"])
        chunk_tokens_list.append(toks)
        for t in set(toks):
            df[t] += 1

    scored: List[Tuple[float, Dict[str, Any]]] = []
    for idx, c in enumerate(chunks):
        toks = chunk_tokens_list[idx]
        tf = Counter(toks)
        lex_score = 0.0
        for qt in q_tokens:
            if tf[qt] > 0:
                idf = math.log((total_docs + 1) / (df[qt] + 1)) + 1.0
                lex_score += tf[qt] * idf

        c_emb = c.get("embedding") or []
        if q_emb_remote and len(c_emb) == len(q_emb_remote):
            vec_score = max(0.0, _cosine_similarity(q_emb_remote, c_emb))
        else:
            c_local = c_emb if len(c_emb) == len(q_emb_local) else _local_dense_embedding(c["text"])
            vec_score = max(0.0, _cosine_similarity(q_emb_local, c_local))

        # Combine exact lexical match strength with dense vector similarity
        combined = lex_score + (vec_score * 3.5 if lex_score > 0 or vec_score >= 0.28 else 0.0)
        if combined > 0:
            scored.append((combined, c))

    scored.sort(key=lambda x: x[0], reverse=True)
    return scored[:top_k]


def _extract_chapter_section(pages: List[Tuple[int, str]], chapter_query: str) -> List[Tuple[int, str]]:
    """Find lines belonging to a specific chapter/section heading (e.g., 'chapter 2')."""
    match = re.search(r"(chapter|section|unit|part)\s+([0-9ivx]+)", chapter_query.lower())
    if not match:
        return []
    kind, num = match.group(1), match.group(2)
    target_pat = re.compile(rf"\b{kind}\s*{re.escape(num)}\b", re.IGNORECASE)
    next_pat = re.compile(r"^(chapter|section|unit|part)\s+[0-9ivx]+\b", re.IGNORECASE)

    collected: List[Tuple[int, str]] = []
    capturing = False
    for page_num, text in pages:
        for line in text.splitlines():
            s = line.strip()
            if not s:
                continue
            if target_pat.search(s):
                capturing = True
                collected.append((page_num, s))
                continue
            if capturing:
                if next_pat.match(s):
                    return collected
                collected.append((page_num, s))
    return collected


# ---------------------------------------------------------------------------
# External LLM Connector (Optional OpenAI-compatible API; key stays server-side)
# ---------------------------------------------------------------------------
def _call_external_llm(
    system_prompt: str,
    user_prompt: str,
    history: Optional[List[Dict[str, Any]]] = None,
) -> Optional[str]:
    if not Config.AI_API_KEY:
        return None
    endpoint = f"{Config.AI_API_BASE.rstrip('/')}/chat/completions"
    messages: List[Dict[str, str]] = [{"role": "system", "content": system_prompt}]
    for item in (history or [])[-6:]:
        role = "assistant" if item.get("role") == "assistant" else "user"
        msg = (item.get("message") or "").strip()
        if msg:
            messages.append({"role": role, "content": msg[:1200]})
    messages.append({"role": "user", "content": user_prompt})

    payload = json.dumps({
        "model": Config.AI_MODEL,
        "messages": messages,
        "temperature": 0.25,
    }).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=payload,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {Config.AI_API_KEY}",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=22) as resp:
            body = json.loads(resp.read().decode("utf-8"))
        return body["choices"][0]["message"]["content"].strip()
    except (urllib.error.URLError, KeyError, IndexError, ValueError, TimeoutError):
        return None


# ---------------------------------------------------------------------------
# 1. AI Storage Assistant (Strictly Real Database + AWS S3 Metrics)
# ---------------------------------------------------------------------------
def _is_storage_question(q_lower: str) -> bool:
    patterns = (
        "how much storage", "storage used", "used storage", "storage left",
        "remaining storage", "available storage", "free space", "quota",
        "largest file", "biggest file", "heaviest file", "large file",
        "how many file", "file count", "uploaded file", "total file",
        "organize my file", "clean up", "cleanup", "duplicate", "recycle bin",
        "trash", "my bucket", "s3 usage", "storage usage", "256 gb",
    )
    return any(p in q_lower for p in patterns)


def _answer_storage_question(question: str, sc: Dict[str, Any]) -> Dict[str, Any]:
    q_lower = question.lower()
    if Config.AI_API_KEY:
        sys_p = (
            "You are CloudVault Storage Assistant. Answer ONLY using the user's verified backend database "
            "and Amazon S3 telemetry JSON below. Never invent file counts, file sizes, or storage numbers."
        )
        usr_p = f"Verified User Storage Telemetry:\n{json.dumps(sc, indent=2)}\n\nQuestion: {question}"
        llm = _call_external_llm(sys_p, usr_p)
        if llm:
            return {"answer": llm, "sources": [], "engine": f"cloudvault-storage-ai ({Config.AI_MODEL})", "intent": "storage"}

    used_fmt = sc.get("used_fmt", "0 B")
    quota_fmt = sc.get("quota_fmt", "256 GB")
    avail_fmt = sc.get("available_fmt", quota_fmt)
    pct = sc.get("quota_pct", 0.0)
    total_files = sc.get("total_files", 0)
    trashed_files = sc.get("trashed_files", 0)
    total_folders = sc.get("total_folders", 0)
    largest = sc.get("largest_files", [])
    dup_groups = sc.get("duplicate_groups", [])
    root_files = sc.get("root_files", [])
    cats = sc.get("categories", {})

    # Largest files query
    if any(k in q_lower for k in ("largest", "biggest", "heaviest", "top file", "big file")):
        if not largest:
            ans = (
                f"You currently have **0 active files** in your S3 vault (`{sc.get('bucket_name', 'S3')}`).\n\n"
                f"- **Used Storage:** {used_fmt} of {quota_fmt} ({pct}%)\n"
                f"- **Remaining Storage:** {avail_fmt}"
            )
        else:
            lines = [
                f"{idx}. **{f['file_name']}** — `{f['size_fmt']}` (Folder: `{f['folder_path']}`, Category: {f['ai_category']})"
                for idx, f in enumerate(largest[:5], start=1)
            ]
            ans = (
                f"### Largest Files in Your S3 Vault\n"
                + "\n".join(lines)
                + f"\n\n**Total Used:** {used_fmt} of {quota_fmt} ({pct}%) · **Remaining:** {avail_fmt}"
            )
        return {"answer": ans, "sources": [], "engine": "cloudvault-storage-ai", "intent": "storage"}

    # Organization recommendations
    if any(k in q_lower for k in ("organize", "clean", "sort", "tidy", "recommend", "optimize", "duplicate")):
        tips: List[str] = []
        if root_files:
            sample = ", ".join(f"`{rf['file_name']}`" for rf in root_files[:4])
            tips.append(
                f"- **Move {len(root_files)} root-level file(s) into folders:** Files such as {sample} sit in `/`. "
                f"Group them by category (e.g., `/Documents`, `/Projects`, `/Media`)."
            )
        if dup_groups:
            tips.append(
                f"- **Remove {len(dup_groups)} SHA-256 duplicate group(s):** Open **Duplicates (SHA256)** in the sidebar to reclaim space without losing unique data."
            )
        if trashed_files > 0:
            tips.append(
                f"- **Empty Recycle Bin ({trashed_files} trashed item(s)):** Review and permanently delete unneeded files from **Trash**."
            )
        active_cats = [f"{v['label']} ({v['count']})" for v in cats.values() if v.get("count", 0) > 0]
        if active_cats:
            tips.append(f"- **Detected Categories:** {', '.join(active_cats)} — create matching folders or use AI Search & Tags.")
        if not tips:
            tips.append("- Your vault is neatly organized with zero detected duplicates or trashed clutter!")
        ans = (
            f"### Smart File Organization Plan ({total_files} Active Files across {total_folders} Folders)\n"
            + "\n".join(tips)
            + f"\n\n**Current Quota:** {used_fmt} used of {quota_fmt} ({avail_fmt} available)"
        )
        return {"answer": ans, "sources": [], "engine": "cloudvault-storage-ai", "intent": "storage"}

    # Default comprehensive live storage report (covers used, remaining, file counts, bucket)
    warn_line = ""
    if pct >= 100:
        warn_line = "\n- **Alert:** You have reached **100%** of your storage quota. Delete files or ask an Admin to increase your quota."
    elif pct >= 90:
        warn_line = f"\n- **Alert:** Critical usage (**{pct}% >= 90%**). Consider cleaning up duplicates or large files."
    elif pct >= 80:
        warn_line = f"\n- **Alert:** Storage warning (**{pct}% >= 80%**)."

    cat_summary = ", ".join(f"{v['label']}: {v['count']}" for v in cats.values() if v.get("count", 0) > 0) or "None yet"
    top_largest = (
        f"1. **{largest[0]['file_name']}** (`{largest[0]['size_fmt']}`)" if largest else "No files uploaded yet"
    )
    ans = (
        f"### Live Storage & S3 Vault Summary\n"
        f"- **Total Assigned Quota:** {quota_fmt} (Platform Pool: {sc.get('app_quota_fmt', '256 GB')})\n"
        f"- **Storage Used:** {used_fmt} (**{pct}%**)\n"
        f"- **Storage Remaining:** {avail_fmt}\n"
        f"- **Uploaded Files:** {total_files} active file(s) · {trashed_files} in Trash · {total_folders} folder(s)\n"
        f"- **Largest File:** {top_largest}\n"
        f"- **By Category:** {cat_summary}\n"
        f"- **S3 Backend:** `{sc.get('bucket_name', 'cloudvault-aws-storage-private')}` ({sc.get('storage_mode', 'local_s3').upper()} · {sc.get('aws_region', 'ap-south-1')})"
        f"{warn_line}"
    )
    return {"answer": ans, "sources": [], "engine": "cloudvault-storage-ai", "intent": "storage"}


# ---------------------------------------------------------------------------
# 2. AI Chat Assistant (General, Cloud Computing, AWS S3 & CloudVault Help)
# ---------------------------------------------------------------------------
def _answer_general_chat(
    question: str,
    user: Dict[str, Any],
    storage_context: Dict[str, Any],
    history: List[Dict[str, Any]],
) -> Dict[str, Any]:
    q_lower = question.lower().strip()
    name = (user.get("full_name") or "there").split()[0]

    if Config.AI_API_KEY:
        sys_p = (
            "You are CloudVault AI, an intelligent enterprise cloud assistant inside CloudVault (AWS S3 + Flask cloud storage). "
            "Help users with general questions, cloud computing, AWS S3, and CloudVault website features. "
            f"Authenticated user: {user.get('full_name')} ({user.get('email')}). Platform total quota: {storage_context.get('app_quota_fmt', '256 GB')}. "
            "Never claim you accessed private documents unless excerpts were provided."
        )
        llm = _call_external_llm(sys_p, question, history=history)
        if llm:
            return {"answer": llm, "sources": [], "engine": f"cloudvault-chat ({Config.AI_MODEL})", "intent": "chat"}

    # Greetings & conversational check-ins
    if re.match(r"^(hi|hello|hey|good\s+(morning|afternoon|evening)|greetings|namaste)\b", q_lower):
        return {
            "answer": (
                f"Hello **{name}**! I am **CloudVault AI**, your intelligent cloud and document assistant.\n\n"
                f"Here is what I can help you with right now:\n"
                f"- **Cloud & AWS S3:** Explain buckets, pre-signed URLs, IAM, encryption, versioning, and Glacier lifecycle policies.\n"
                f"- **Your Live Storage ({storage_context.get('used_fmt', '0 B')} / {storage_context.get('quota_fmt', '256 GB')}):** Ask *\"Which files are largest?\"* or *\"How can I organize my files?\"*\n"
                f"- **PDF & Document RAG:** Select or attach a PDF to summarize, generate study notes, create a quiz, translate, or ask page-cited questions."
            ),
            "sources": [],
            "engine": "cloudvault-chat-ai",
            "intent": "chat",
        }

    # Capabilities / help / website functionality
    if any(k in q_lower for k in ("who are you", "what can you do", "help me", "how does cloudvault", "how to use", "website", "features")):
        return {
            "answer": (
                "### How CloudVault AI Works\n"
                "CloudVault combines secure **Amazon S3 object storage (256 GB configurable quota)** with an integrated AI workspace:\n"
                "1. **Upload & Auto-Organize:** Files are validated, SHA-256 hashed for duplicate detection, AI-tagged by category, and encrypted inside private S3 keys.\n"
                "2. **Role-Based Security & OTP:** Separate User (`/login`) and Admin (`/admin/login`) flows with 6-digit Amazon SES email & SNS SMS OTP verification.\n"
                "3. **Pre-Signed URLs & Sharing:** Temporary time-limited upload/download URLs, password-protected share links, and Team Folders.\n"
                "4. **CloudVault AI Tools:** RAG Q&A over PDFs, Summarizer, Study Notes, Quiz Generator, Translator, Smart Search, and Live Storage Advisor."
            ),
            "sources": [],
            "engine": "cloudvault-chat-ai",
            "intent": "chat",
        }

    # AWS S3 concepts
    if any(k in q_lower for k in ("s3", "simple storage service", "pre-signed", "presigned", "bucket", "lifecycle", "glacier", "versioning")):
        return {
            "answer": (
                "### Amazon S3 (Simple Storage Service) Explained\n"
                "- **Object Storage vs. File Systems:** S3 stores immutable objects (data + metadata + key) inside a **Bucket** (`"
                f"{storage_context.get('bucket_name', 'cloudvault-aws-storage-private')}`), engineered for **99.999999999% (11 nines)** durability.\n"
                "- **Pre-Signed URLs:** Instead of sharing AWS credentials in the browser, the Flask backend generates a cryptographically signed, short-lived URL allowing authorized uploads/downloads directly against S3.\n"
                "- **S3 Versioning:** Protects against accidental overwrites/deletes by retaining previous object versions so CloudVault lets you restore earlier versions in 1 click.\n"
                "- **Lifecycle Policies:** Automatically transitions infrequently accessed objects from `STANDARD` -> `STANDARD_IA` (30 days) -> `GLACIER` (90 days) to optimize storage cost."
            ),
            "sources": [],
            "engine": "cloudvault-chat-ai",
            "intent": "chat",
        }

    # Cloud computing concepts (IAM, DynamoDB, Encryption, Cloud models, RAG)
    if any(k in q_lower for k in ("cloud computing", "iaas", "paas", "saas", "aws", "iam", "dynamodb", "encryption", "aes", "ec2", "rag")):
        return {
            "answer": (
                "### Cloud Computing & Security Architecture Concepts\n"
                "- **Service Models:** **IaaS** (EC2 virtual compute & VPC), **PaaS** (managed runtimes/databases), and **SaaS** (turnkey web apps like CloudVault).\n"
                "- **IAM & Least Privilege:** AWS IAM roles grant backend servers scoped permissions (e.g., S3 object CRUD, SES, SNS) so access keys never touch frontend JavaScript.\n"
                "- **Security Layers in CloudVault:** Server-side **AES-256** object encryption, bcrypt/Werkzeug salted password hashing, 5-minute expiring OTPs, login rate limiting, and strict per-user `s3_prefix` ownership checks.\n"
                "- **RAG (Retrieval-Augmented Generation):** Documents are extracted, split into overlapping page chunks, embedded as vectors, retrieved by relevance, and cited (`[file p.X]`) so AI answers stay factual."
            ),
            "sources": [],
            "engine": "cloudvault-chat-ai",
            "intent": "chat",
        }

    # Conversational fallback for general questions
    return {
        "answer": (
            f"I received your question: *\"{question}\"*\n\n"
            "Here is how I can give you the sharpest answer:\n"
            "- **Asking about Cloud / AWS / CloudVault?** Try specific keywords like *\"Explain S3 pre-signed URLs\"*, *\"How does IAM security work?\"*, or *\"What are CloudVault features?\"*\n"
            "- **Asking about your files or 256 GB quota?** Try *\"How much storage have I used?\"* or *\"Which files are largest?\"*\n"
            "- **Asking about a document?** Select or attach a PDF in the **Document Picker** on the left and switch to **PDF RAG** or **Document Tools**.\n\n"
            "*(Tip: Set `AI_API_KEY` in `.env` to connect an external LLM such as GPT-4o-mini for open-ended world knowledge answers.)*"
        ),
        "sources": [],
        "engine": "cloudvault-chat-ai",
        "intent": "chat",
    }


# ---------------------------------------------------------------------------
# 3. AI Document Tools (Summarizer, Notes, Quiz/Q&A, Translator, Smart Search)
# ---------------------------------------------------------------------------
_TRANSLATION_GLOSSARIES: Dict[str, Dict[str, Any]] = {
    "spanish": {
        "hdr": "Traduccion y Resumen del Documento",
        "src_lbl": "Puntos clave extraidos del documento",
        "note": "Modo bilingue local activo. Configura `AI_API_KEY` en `.env` para traduccion neuronal completa.",
        "terms": {
            "cloud": "nube", "storage": "almacenamiento", "security": "seguridad",
            "encryption": "cifrado", "bucket": "contenedor S3", "document": "documento",
            "summary": "resumen", "user": "usuario", "admin": "administrador",
            "password": "contrasena", "access": "acceso", "version": "version",
            "file": "archivo", "folder": "carpeta", "backup": "copia de seguridad",
            "chapter": "capitulo", "policy": "politica",
        },
    },
    "french": {
        "hdr": "Traduction et Resume du Document",
        "src_lbl": "Points cles extraits du document",
        "note": "Mode bilingue local actif. Definissez `AI_API_KEY` dans `.env` pour une traduction neuronale complete.",
        "terms": {
            "cloud": "nuage", "storage": "stockage", "security": "securite",
            "encryption": "chiffrement", "bucket": "compartiment S3", "document": "document",
            "summary": "resume", "user": "utilisateur", "admin": "administrateur",
            "password": "mot de passe", "access": "acces", "version": "version",
            "file": "fichier", "folder": "dossier", "backup": "sauvegarde",
            "chapter": "chapitre", "policy": "politique",
        },
    },
    "german": {
        "hdr": "Dokumentubersetzung und Zusammenfassung",
        "src_lbl": "Wichtige Auszuge aus dem Dokument",
        "note": "Lokaler zweisprachiger Modus aktiv. Setzen Sie `AI_API_KEY` in `.env` fur vollstandige KI-Ubersetzung.",
        "terms": {
            "cloud": "Cloud", "storage": "Speicher", "security": "Sicherheit",
            "encryption": "Verschlusselung", "bucket": "S3-Bucket", "document": "Dokument",
            "summary": "Zusammenfassung", "user": "Benutzer", "admin": "Administrator",
            "password": "Passwort", "access": "Zugriff", "version": "Version",
            "file": "Datei", "folder": "Ordner", "backup": "Sicherung",
            "chapter": "Kapitel", "policy": "Richtlinie",
        },
    },
    "hindi": {
        "hdr": "दस्तावेज़ सारांश और अनुवाद (Document Translation)",
        "src_lbl": "दस्तावेज़ से मुख्य बिंदु",
        "note": "ऑफ़लाइन द्विभाषी मोड सक्रिय है। पूर्ण न्यूरल अनुवाद के लिए `.env` में `AI_API_KEY` सेट करें।",
        "terms": {
            "cloud": "क्लाउड", "storage": "स्टोरेज", "security": "सुरक्षा",
            "encryption": "एन्क्रिप्शन", "bucket": "S3 बकेट", "document": "दस्तावेज़",
            "summary": "सारांश", "user": "उपयोगकर्ता", "admin": "एडमिन",
            "password": "पासवर्ड", "access": "पहुंच", "file": "फ़ाइल",
            "folder": "फ़ोल्डर", "chapter": "अध्याय", "policy": "नीति",
        },
    },
}


def _collect_doc_sentences(documents: List[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    all_sents: List[Dict[str, Any]] = []
    headings: List[Dict[str, Any]] = []
    for doc in documents:
        pages = extract_document_pages(doc["file_name"], doc.get("mime_type", ""), doc["raw_bytes"])
        for pg, txt in pages:
            for ln in txt.splitlines():
                clean_ln = ln.strip()
                if re.match(r"^(chapter|section|unit|part|\d+\.)\b", clean_ln, re.IGNORECASE) or (clean_ln.endswith(":") and len(clean_ln) < 90):
                    headings.append({"file_name": doc["file_name"], "page": pg, "text": clean_ln.rstrip(".")})
            for sent in _split_sentences(txt):
                toks = _tokenize(sent)
                all_sents.append({
                    "file_id": doc["file_id"],
                    "file_name": doc["file_name"],
                    "page": pg,
                    "text": sent,
                    "tokens": toks,
                })
    return all_sents, headings


def _score_salient_sentences(all_sents: List[Dict[str, Any]], limit: int = 6) -> List[Dict[str, Any]]:
    all_words = Counter(t for s in all_sents for t in s["tokens"])
    scored: List[Tuple[float, Dict[str, Any]]] = []
    seen = set()
    for s in all_sents:
        norm = s["text"].lower()
        if norm in seen or not s["tokens"]:
            continue
        seen.add(norm)
        score = sum(all_words[t] for t in s["tokens"]) / (len(s["tokens"]) ** 0.55)
        scored.append((score, s))
    scored.sort(key=lambda x: x[0], reverse=True)
    return [item[1] for item in scored[:limit]]


def _generate_quiz_from_sentences(sents: List[Dict[str, Any]], doc_names: str) -> Tuple[str, List[Dict[str, Any]]]:
    candidates = [s for s in sents if len(s["text"]) >= 28 and len(s["tokens"]) >= 3]
    top = _score_salient_sentences(candidates or sents, limit=5)
    if not top:
        return f"Not enough factual statements were found in {doc_names} to build a quiz.", []

    qa_blocks: List[str] = [f"### Practice Quiz & Q&A ({doc_names})"]
    for idx, item in enumerate(top, start=1):
        stmt = item["text"].rstrip(".")
        toks = [t for t in item["tokens"] if len(t) >= 4]
        keyword = max(toks, key=len) if toks else "concept"
        masked = re.sub(rf"\b{re.escape(keyword)}\b", "________", stmt, count=1, flags=re.IGNORECASE)
        if masked == stmt:
            prompt_q = f"What key point is stated on page {item['page']} of `{item['file_name']}` regarding **{keyword}**?"
        else:
            prompt_q = f"Fill in the key term from `{item['file_name']}` (p.{item['page']}): *\"{masked}\"*"
        qa_blocks.append(
            f"**Q{idx}.** {prompt_q}\n"
            f"- **Answer:** **{keyword}** — *\"{stmt}\"* (`{item['file_name']} p.{item['page']}`)"
        )
    sources = [{"file_name": c["file_name"], "page": c["page"], "excerpt": c["text"]} for c in top[:4]]
    return "\n\n".join(qa_blocks), sources


def run_document_tool(
    tool: str,
    documents: List[Dict[str, Any]],
    owner_id: str,
    query: str = "",
    target_language: str = "Spanish",
) -> Dict[str, Any]:
    """Execute specialized AI document tools (summarize, notes, quiz, translate, search, explain_topics)."""
    tool_key = (tool or "summarize").strip().lower()
    if not documents:
        return {
            "answer": "Please select or attach at least one uploaded document first.",
            "sources": [],
            "engine": "cloudvault-doc-tools",
            "intent": f"tool:{tool_key}",
        }

    doc_names = ", ".join(d["file_name"] for d in documents)
    chunks = ensure_documents_indexed(owner_id, documents)
    all_sents, headings = _collect_doc_sentences(documents)

    if not all_sents:
        return {
            "answer": f"Could not extract readable text from `{doc_names}`. Please upload a text-based PDF, Markdown, CSV, JSON, or TXT file.",
            "sources": [],
            "engine": "cloudvault-doc-tools",
            "intent": f"tool:{tool_key}",
        }

    if Config.AI_API_KEY and tool_key != "search":
        sample_excerpts = "\n\n".join(f"[{c['file_name']} - p.{c['page']}] {c['text']}" for c in chunks[:14])
        tool_instructions = {
            "summarize": "Produce a clear, structured executive summary of the uploaded document(s) citing [file p.X].",
            "short_summary": "Produce a concise 4-bullet summary of the uploaded document(s) citing [file p.X].",
            "notes": "Generate clean, structured Markdown study notes with headings, bullet points, key definitions, and page numbers.",
            "quiz": "Generate 5 study questions with grounded answers and key terms based strictly on the excerpts, citing page numbers.",
            "qa": "Generate 5 comprehensive Q&A pairs based strictly on the excerpts with page citations.",
            "explain_topics": "Identify complex concepts or technical topics in the excerpts and explain them in plain language with page numbers.",
            "important_sections": "List the most important chapters/sections and their core takeaways with page citations.",
            "translate": f"Translate the main content and key points of the excerpts accurately into {target_language}, preserving citations.",
        }
        instr = tool_instructions.get(tool_key, "Analyze the excerpts concisely with citations.")
        llm = _call_external_llm(
            f"You are CloudVault AI Document Tools. {instr} Never invent facts missing from the excerpts.",
            f"Excerpts from {doc_names}:\n{sample_excerpts}\n\nAdditional instruction: {query or tool_key}",
        )
        if llm:
            top_src = [{"file_name": c["file_name"], "page": c["page"], "excerpt": c["text"]} for c in chunks[:4]]
            return {"answer": llm, "sources": top_src, "engine": f"cloudvault-tools ({Config.AI_MODEL})", "intent": f"tool:{tool_key}"}

    # Built-in Zero-Config Engines
    if tool_key == "search":
        search_q = (query or "").strip()
        if not search_q:
            return {"answer": "Enter a search phrase or keyword to search across your documents.", "sources": [], "engine": "cloudvault-rag-search", "intent": "tool:search"}
        hits = _hybrid_rag_retrieve(search_q, chunks, top_k=6)
        if not hits:
            return {
                "answer": f"No matching passages for **\"{search_q}\"** were found across `{doc_names}`.",
                "sources": [],
                "engine": "cloudvault-rag-search",
                "intent": "tool:search",
            }
        lines = [f"- **{c['file_name']} (p.{c['page']}, score {round(score, 2)})**: {c['text']}" for score, c in hits]
        return {
            "answer": f"### Smart Search Results for *\"{search_q}\"*\n\n" + "\n".join(lines),
            "sources": [{"file_name": c["file_name"], "page": c["page"], "excerpt": c["text"]} for _, c in hits[:4]],
            "engine": "cloudvault-rag-search",
            "intent": "tool:search",
        }

    if tool_key in ("quiz", "qa"):
        quiz_ans, srcs = _generate_quiz_from_sentences(all_sents, doc_names)
        return {"answer": quiz_ans, "sources": srcs, "engine": "cloudvault-quiz-ai", "intent": f"tool:{tool_key}"}

    if tool_key == "notes":
        top = _score_salient_sentences(all_sents, limit=7)
        sec_block = (
            "\n".join(f"- **{h['text']}** (`{h['file_name']} p.{h['page']}`)" for h in headings[:6])
            if headings
            else f"- Core content extracted across {len({s['page'] for s in all_sents})} page(s)"
        )
        notes_block = "\n".join(f"- {s['text']} *({s['file_name']} p.{s['page']})*" for s in top)
        ans = (
            f"### Study Notes — {doc_names}\n\n"
            f"#### Identified Sections\n{sec_block}\n\n"
            f"#### Key Study Points\n{notes_block}"
        )
        return {
            "answer": ans,
            "sources": [{"file_name": c["file_name"], "page": c["page"], "excerpt": c["text"]} for c in top[:4]],
            "engine": "cloudvault-notes-ai",
            "intent": "tool:notes",
        }

    if tool_key in ("explain_topics", "important_sections"):
        top = _score_salient_sentences(all_sents, limit=6)
        sec_lines = (
            "\n".join(f"- **{h['text']}** — `{h['file_name']} p.{h['page']}`" for h in headings[:6])
            if headings
            else "- Document overview and primary paragraphs"
        )
        concept_terms = Counter(t for s in all_sents for t in s["tokens"] if len(t) >= 5).most_common(5)
        concepts_str = ", ".join(f"`{term}`" for term, _ in concept_terms) or "`cloud`"
        bullets = "\n".join(f"- **{s['file_name']} (p.{s['page']})**: {s['text']}" for s in top[:5])
        ans = (
            f"### Important Sections & Key Topics ({doc_names})\n\n"
            f"**Recurring Concepts:** {concepts_str}\n\n"
            f"**Sections Identified:**\n{sec_lines}\n\n"
            f"**Detailed Takeaways:**\n{bullets}"
        )
        return {
            "answer": ans,
            "sources": [{"file_name": c["file_name"], "page": c["page"], "excerpt": c["text"]} for c in top[:4]],
            "engine": "cloudvault-doc-ai",
            "intent": f"tool:{tool_key}",
        }

    if tool_key == "translate":
        lang_key = (target_language or "spanish").strip().lower()
        top = _score_salient_sentences(all_sents, limit=5)
        glossary = _TRANSLATION_GLOSSARIES.get(lang_key)
        lines: List[str] = []
        if glossary:
            term_pairs = []
            joined_lower = " ".join(s["text"].lower() for s in top)
            for en_w, tr_w in glossary["terms"].items():
                if en_w in joined_lower:
                    term_pairs.append(f"`{en_w}` -> **{tr_w}**")
            for s in top:
                tr_text = s["text"]
                for en_w, tr_w in glossary["terms"].items():
                    tr_text = re.sub(rf"\b{re.escape(en_w)}\b", tr_w, tr_text, flags=re.IGNORECASE)
                lines.append(f"- **({s['file_name']} p.{s['page']})** {tr_text}")
            vocab_line = f"\n\n**Key Term Glossary ({target_language.title()}):** " + (", ".join(term_pairs) if term_pairs else "Core terminology preserved")
            ans = (
                f"### {glossary['hdr']} ({target_language.title()})\n"
                + "\n".join(lines)
                + vocab_line
                + f"\n\n*{glossary['note']}*"
            )
        else:
            lines = [f"- **({s['file_name']} p.{s['page']})** {s['text']}" for s in top]
            ans = (
                f"### Document Excerpts Prepared for {target_language.title()} Translation\n"
                + "\n".join(lines)
                + f"\n\n*Configure `AI_API_KEY` in `.env` to enable full neural translation into {target_language.title()}.*"
            )
        return {
            "answer": ans,
            "sources": [{"file_name": c["file_name"], "page": c["page"], "excerpt": c["text"]} for c in top[:4]],
            "engine": "cloudvault-translator",
            "intent": "tool:translate",
        }

    # Summarize / Short Summary
    is_short = tool_key == "short_summary" or "short" in (query or "").lower()
    top = _score_salient_sentences(all_sents, limit=4 if is_short else 6)
    bullets = "\n".join(f"- **{s['file_name']} (p.{s['page']})**: {s['text']}" for s in top)
    ans = f"### Document Summary ({doc_names})\n\n{bullets}"
    return {
        "answer": ans,
        "sources": [{"file_name": c["file_name"], "page": c["page"], "excerpt": c["text"]} for c in top[:4]],
        "engine": "cloudvault-pdf-nlp",
        "intent": f"tool:{tool_key}",
    }


# ---------------------------------------------------------------------------
# 4. RAG Document Q&A (Backwards Compatible + Upgraded Hybrid Vector Retrieval)
# ---------------------------------------------------------------------------
def answer_document_question(
    question: str,
    documents: List[Dict[str, Any]],
    owner_id: Optional[str] = None,
    history: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Answer user questions grounded strictly in uploaded S3 documents using RAG."""
    q = (question or "").strip()
    if not q:
        return {"answer": "Please enter a question about your uploaded document(s).", "sources": [], "engine": "cloudvault-rag", "intent": "pdf"}

    q_lower = q.lower()

    # Check if user asked for Notes, Quiz, Translation, or Summary naturally in PDF Q&A
    if any(k in q_lower for k in ("quiz", "mcq", "practice question", "question-and-answer", "question and answer", "q&a")):
        return run_document_tool("quiz", documents, owner_id or "", query=q)
    if any(k in q_lower for k in ("study notes", "make notes", "generate notes", "notes from")):
        return run_document_tool("notes", documents, owner_id or "", query=q)
    if "translate" in q_lower:
        lang = "Spanish"
        for cand in ("spanish", "french", "german", "hindi", "japanese", "arabic", "portuguese"):
            if cand in q_lower:
                lang = cand.title()
                break
        return run_document_tool("translate", documents, owner_id or "", query=q, target_language=lang)

    # Index & chunk documents cleanly
    if owner_id:
        chunks = ensure_documents_indexed(owner_id, documents)
    else:
        chunks = []
        for doc in documents:
            pages = extract_document_pages(doc["file_name"], doc.get("mime_type", ""), doc["raw_bytes"])
            for ch in _chunk_pages(pages):
                chunks.append({
                    "file_id": doc["file_id"],
                    "file_name": doc["file_name"],
                    "page": ch["page"],
                    "text": ch["text"],
                    "embedding": _local_dense_embedding(ch["text"]),
                })

    if not chunks:
        return {
            "answer": "I could not extract readable text from the selected document(s). Please select a text-based PDF, Markdown, CSV, JSON, or TXT file.",
            "sources": [],
            "engine": "cloudvault-rag",
            "intent": "pdf",
        }

    # Optional external LLM grounded strictly in top-ranked RAG chunks
    if Config.AI_API_KEY:
        hits = _hybrid_rag_retrieve(q, chunks, top_k=8)
        selected_chunks = [c for _, c in hits] or chunks[:6]
        blocks = [f"[{c['file_name']} - Page {c['page']}] {c['text']}" for c in selected_chunks]
        sys_p = (
            "You are CloudVault AI PDF Assistant. Answer strictly using ONLY the retrieved document chunks below. "
            "Always cite file names and page numbers. If the answer is missing from these chunks, state clearly "
            "that the information is unavailable in the uploaded document(s)."
        )
        llm_ans = _call_external_llm(sys_p, "Retrieved Chunks:\n" + "\n\n".join(blocks) + f"\n\nQuestion: {q}", history=history)
        if llm_ans:
            return {
                "answer": llm_ans,
                "sources": [{"file_name": c["file_name"], "page": c["page"], "excerpt": c["text"]} for c in selected_chunks[:4]],
                "engine": f"cloudvault-rag ({Config.AI_MODEL})",
                "intent": "pdf",
            }

    # Chapter / Section specific queries (e.g., "Explain chapter 2")
    if re.search(r"\b(chapter|section|unit|part)\s+[0-9ivx]+\b", q_lower):
        matched_lines: List[Dict[str, Any]] = []
        for doc in documents:
            pages = extract_document_pages(doc["file_name"], doc.get("mime_type", ""), doc["raw_bytes"])
            sec = _extract_chapter_section(pages, q_lower)
            for pg, ln in sec:
                matched_lines.append({"file_name": doc["file_name"], "page": pg, "text": ln})
        if matched_lines:
            body = "\n".join(f"- {m['text']}" for m in matched_lines[:10])
            return {
                "answer": f"Here is what the uploaded document says for that section:\n\n{body}",
                "sources": [{"file_name": m["file_name"], "page": m["page"], "excerpt": m["text"]} for m in matched_lines[:4]],
                "engine": "cloudvault-pdf-rag",
                "intent": "pdf",
            }
        return {
            "answer": f"That section is not available in the selected uploaded document(s) ({', '.join(d['file_name'] for d in documents)}).",
            "sources": [],
            "engine": "cloudvault-pdf-rag",
            "intent": "pdf",
        }

    # Summarization / Short summary / Important points
    if any(k in q_lower for k in ("summarize", "summary", "overview", "tldr", "short summary", "important points", "key points", "takeaways", "bullet")):
        tool_name = "short_summary" if "short" in q_lower else "summarize"
        if any(k in q_lower for k in ("important", "section", "topic")):
            if "section" in q_lower or "topic" in q_lower:
                tool_name = "important_sections"
        return run_document_tool(tool_name, documents, owner_id or "", query=q)

    # Hybrid RAG Retrieval for specific questions
    q_tokens = _tokenize(q)
    if not q_tokens:
        return {
            "answer": "Please ask a more specific question about your uploaded document(s).",
            "sources": [],
            "engine": "cloudvault-pdf-rag",
            "intent": "pdf",
        }

    # Enforce strict lexical match when querying specific words unless semantic score is clear
    hits = _hybrid_rag_retrieve(q, chunks, top_k=5)
    # Verify at least 1 query token appears in top chunks to prevent false hallucinations on out-of-scope queries
    lex_verified = [
        (sc, ch) for sc, ch in hits
        if any(qt in set(_tokenize(ch["text"])) for qt in q_tokens)
    ]
    if not lex_verified:
        return {
            "answer": f"Information about \"{q}\" is unavailable in the selected uploaded document(s) ({', '.join(d['file_name'] for d in documents)}).",
            "sources": [],
            "engine": "cloudvault-pdf-rag",
            "intent": "pdf",
        }

    top_hits = [item[1] for item in lex_verified[:4]]
    bullets = "\n".join(f"- **{c['file_name']} (p.{c['page']})**: {c['text']}" for c in top_hits)
    return {
        "answer": f"Based on your uploaded document(s):\n\n{bullets}",
        "sources": [{"file_name": c["file_name"], "page": c["page"], "excerpt": c["text"]} for c in top_hits],
        "engine": "cloudvault-pdf-rag",
        "intent": "pdf",
    }


# ---------------------------------------------------------------------------
# 5. Unified CloudVault AI Assistant Entrypoint
# ---------------------------------------------------------------------------
def handle_ai_assistant_query(
    *,
    question: str,
    user: Dict[str, Any],
    storage_context: Dict[str, Any],
    documents: List[Dict[str, Any]],
    history: List[Dict[str, Any]],
    mode: str = "auto",
    tool: str = "",
    target_language: str = "Spanish",
    explicit_files_selected: bool = False,
) -> Dict[str, Any]:
    """Route queries across General/AWS Chat, Live Storage Advisor, PDF RAG Q&A, and Document Tools."""
    q = (question or "").strip()
    m = (mode or "auto").strip().lower()
    t = (tool or "").strip().lower()
    q_lower = q.lower()

    if t:
        return run_document_tool(t, documents, user["user_id"], query=q, target_language=target_language)

    if m == "storage" or (m in ("auto", "chat") and _is_storage_question(q_lower)):
        return _answer_storage_question(q or "Summarize my storage usage", storage_context)

    if m == "chat":
        return _answer_general_chat(q, user, storage_context, history)

    if m in ("pdf", "tool"):
        if not documents:
            return {
                "answer": "Please select or attach a PDF/text document first so I can analyze its contents.",
                "sources": [],
                "engine": "cloudvault-rag",
                "intent": "pdf",
            }
        return answer_document_question(q, documents, owner_id=user["user_id"], history=history)

    # Smart Auto mode: route cloud-concept / greetings cleanly even when a default PDF checkbox is ticked
    asks_about_doc = any(
        k in q_lower
        for k in (
            "this document", "this pdf", "uploaded pdf", "uploaded document",
            "chapter ", "section ", "summarize", "summary", "important points",
            "key points", "study notes", "quiz", "translate",
        )
    )
    asks_cloud_concept = any(
        k in q_lower
        for k in (
            "pre-signed", "presigned", "s3", "cloud computing", "iaas", "paas",
            "saas", "iam", "dynamodb", "versioning", "glacier", "who are you",
            "what can you do", "how does cloudvault", "hello", "hi", "hey",
        )
    )
    if asks_about_doc and documents:
        return answer_document_question(q, documents, owner_id=user["user_id"], history=history)
    if asks_cloud_concept and not asks_about_doc:
        return _answer_general_chat(q, user, storage_context, history)

    if explicit_files_selected and documents:
        return answer_document_question(q, documents, owner_id=user["user_id"], history=history)

    return _answer_general_chat(q, user, storage_context, history)
