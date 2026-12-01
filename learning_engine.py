# learning_engine.py
"""Adaptive Self-Learning AI Engine for Cyber Threat Sentinel.

Provides continuous, lightweight local Machine Learning and adaptive scoring:
- Extracts token frequencies, n-grams, and structural features from URLs, commands, and files
- Trains continuously from scan_history.json and every new scan
- Stores persistent model state in ai_model_state.json
- Supports active user feedback (Confirm Verdict / Override Teach AI)
- Generalizes pattern corrections immediately to similar future inputs
- Exposes model maturity, sample counts, and confidence metrics
"""

import json
import math
import os
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union

MODEL_STATE_FILE = Path(__file__).parent / "ai_model_state.json"
HISTORY_FILE = Path(__file__).parent / "scan_history.json"


def normalize_text_for_tokens(text: str) -> str:
    """Normalizes raw input for robust tokenization."""
    if not text:
        return ""
    text = text.strip().lower()
    # Unquote URL encodings if present
    import urllib.parse
    try:
        text = urllib.parse.unquote(text)
    except Exception:
        pass
    return text


def extract_features(text: str, target_type: str = "text") -> Dict[str, float]:
    """Extracts token frequencies, sub-word tokens, and structural features."""
    features: Dict[str, float] = {}
    norm = normalize_text_for_tokens(text)
    if not norm:
        return features

    # 1. Word / Symbol Tokens (split on common delimiters)
    tokens = re.findall(r"[a-zA-Z0-9_\-\.]+|[^\w\s]", norm)
    for t in tokens:
        if len(t) >= 2:
            features[t] = features.get(t, 0.0) + 1.0

    # 2. Critical LOLBin / Threat Keywords exact tokens
    key_markers = [
        "rundll32", "comsvcs", "comsvcs.dll", "minidump", "lsass", "hklm", "sam",
        "system", "security", "bcdedit", "vssadmin", "delete", "shadows", "powershell",
        "cmd.exe", "reg.exe", "certutil", "bitsadmin", "iex", "invoke-expression",
        "downloadstring", "new-object", "netcat", "nc.exe", "eval", "base64",
        "ipconfig", "flushdns", "ping", "netstat", "get-process", "eicar", "x5o!p%@ap"
    ]
    for km in key_markers:
        if km in norm:
            features[f"kw:{km}"] = features.get(f"kw:{km}", 0.0) + 2.0

    # 3. URL & Path Structure Tokens
    if target_type == "url" or norm.startswith(("http://", "https://", "ftp://")):
        features["STRUCT:is_url"] = 1.0
        try:
            import urllib.parse
            parsed = urllib.parse.urlparse(norm if "://" in norm else f"http://{norm}")
            host = parsed.netloc.lower()
            if host:
                features[f"domain:{host}"] = 2.0
                parts = host.split(".")
                for part in parts:
                    if len(part) > 2:
                        features[f"hostpart:{part}"] = 1.0
            path = parsed.path.lower()
            ext = os.path.splitext(path)[1]
            if ext:
                features[f"ext:{ext}"] = 1.5
        except Exception:
            pass

    # 4. File extension indicators
    for ext in [".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".log", ".txt", ".json", ".zip"]:
        if ext in norm:
            features[f"filetype:{ext}"] = 1.0

    # 5. Suspicious structural traits
    if re.search(r"\b(password|admin|root|login|token)\b", norm):
        features["TRAIT:credential_term"] = 1.0
    if re.search(r"-[a-zA-Z]\s+|/[a-zA-Z]\s+", norm):
        features["TRAIT:cli_flags"] = 1.0
    if len(norm) > 120:
        features["TRAIT:long_input"] = 1.0
    if any(c in norm for c in ["|", ";", "&&", "||"]):
        features["TRAIT:command_chaining"] = 1.5

    return features


class AdaptiveThreatModel:
    """Adaptive Naive Bayes / Log-Odds & TF-IDF model that learns continuously."""

    def __init__(self, state_file: Path = MODEL_STATE_FILE):
        self.state_file = state_file
        self.sample_count: int = 0
        self.threat_count: int = 0
        self.safe_count: int = 0
        self.token_threat_counts: Dict[str, float] = {}
        self.token_safe_counts: Dict[str, float] = {}
        self.token_doc_freq: Dict[str, int] = {}
        self.user_overrides: Dict[str, Dict[str, Any]] = {}
        self.feedback_boosts: Dict[str, float] = {}
        self.last_updated: str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.load()

    def _make_key(self, text: str) -> str:
        """Creates a stable fingerprint key for exact overrides."""
        cleaned = " ".join(normalize_text_for_tokens(text).split())
        return cleaned[:300]

    def load(self) -> None:
        """Loads state from disk if available."""
        if self.state_file.exists():
            try:
                with open(self.state_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    self.sample_count = data.get("sample_count", 0)
                    self.threat_count = data.get("threat_count", 0)
                    self.safe_count = data.get("safe_count", 0)
                    self.token_threat_counts = data.get("token_threat_counts", {})
                    self.token_safe_counts = data.get("token_safe_counts", {})
                    self.token_doc_freq = data.get("token_doc_freq", {})
                    self.user_overrides = data.get("user_overrides", {})
                    self.feedback_boosts = data.get("feedback_boosts", {})
                    self.last_updated = data.get("last_updated", self.last_updated)
            except Exception as e:
                print(f"[AdaptiveThreatModel] Warning loading state: {e}")

    def save(self) -> None:
        """Persists model state to JSON."""
        data = {
            "version": "2.0-adaptive",
            "last_updated": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "sample_count": self.sample_count,
            "threat_count": self.threat_count,
            "safe_count": self.safe_count,
            "token_threat_counts": self.token_threat_counts,
            "token_safe_counts": self.token_safe_counts,
            "token_doc_freq": self.token_doc_freq,
            "user_overrides": self.user_overrides,
            "feedback_boosts": self.feedback_boosts,
        }
        try:
            temp_file = self.state_file.with_suffix(".tmp")
            with open(temp_file, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
            temp_file.replace(self.state_file)
        except Exception as e:
            print(f"[AdaptiveThreatModel] Error saving state: {e}")

    def calculate_maturity(self) -> int:
        """Calculates model maturity percentage (15% to 99%) based on sample volume."""
        n = self.sample_count
        if n <= 0:
            return 25
        # Exponential convergence: 10 samples -> ~65%, 25 samples -> ~88%, 50+ samples -> 97-99%
        val = int(15 + 84 * (1.0 - math.exp(-n / 18.0)))
        return max(15, min(99, val))

    def train_from_history(self, records: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Performs a full re-train / synchronization from the scan history records."""
        # Reset counts but preserve user overrides
        self.sample_count = 0
        self.threat_count = 0
        self.safe_count = 0
        self.token_threat_counts = {}
        self.token_safe_counts = {}
        self.token_doc_freq = {}

        for r in records:
            # Determine effective label (overridden or raw)
            is_threat = r.get("is_danger", False)
            target = r.get("full_target") or r.get("name") or ""
            target_type = r.get("type", "text")

            # Check if this record had user override
            key = self._make_key(target)
            if key in self.user_overrides:
                is_threat = self.user_overrides[key].get("is_danger", is_threat)

            weight = 3.0 if r.get("user_feedback") == "override" else 1.0
            self._ingest_sample(target, is_threat, target_type=target_type, weight=weight)

        self.last_updated = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.save()
        return {
            "samples": self.sample_count,
            "threats": self.threat_count,
            "safes": self.safe_count,
            "maturity": self.calculate_maturity(),
        }

    def _ingest_sample(self, text: str, is_danger: bool, target_type: str = "text", weight: float = 1.0) -> None:
        """Internal helper to update token statistics."""
        feats = extract_features(text, target_type=target_type)
        if not feats:
            return

        self.sample_count += 1
        if is_danger:
            self.threat_count += 1
        else:
            self.safe_count += 1

        for token, count in feats.items():
            self.token_doc_freq[token] = self.token_doc_freq.get(token, 0) + 1
            eff_count = count * weight
            if is_danger:
                self.token_threat_counts[token] = self.token_threat_counts.get(token, 0.0) + eff_count
            else:
                self.token_safe_counts[token] = self.token_safe_counts.get(token, 0.0) + eff_count

    def learn_sample(self, text: str, is_danger: bool, target_type: str = "text", weight: float = 1.0) -> None:
        """Incrementally trains the model on a newly scanned item."""
        self._ingest_sample(text, is_danger, target_type=target_type, weight=weight)
        self.save()

    def apply_user_feedback(
        self,
        target: str,
        new_is_danger: bool,
        feedback_type: str = "override",
    ) -> Dict[str, Any]:
        """Applies active user feedback (Confirm Verdict or Override / Teach AI)."""
        key = self._make_key(target)
        feats = extract_features(target)

        if feedback_type == "override":
            # 1. Register explicit pattern override
            self.user_overrides[key] = {
                "is_danger": new_is_danger,
                "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "sample": target[:100],
            }

            # 2. Apply high-strength online gradient boost to all constituent tokens
            boost_val = 5.0 if new_is_danger else -5.0
            for token in feats.keys():
                self.feedback_boosts[token] = self.feedback_boosts.get(token, 0.0) + boost_val
                # Shift token counts
                if new_is_danger:
                    self.token_threat_counts[token] = self.token_threat_counts.get(token, 0.0) + 4.0
                    self.token_safe_counts[token] = max(0.0, self.token_safe_counts.get(token, 0.0) - 2.0)
                else:
                    self.token_safe_counts[token] = self.token_safe_counts.get(token, 0.0) + 4.0
                    self.token_threat_counts[token] = max(0.0, self.token_threat_counts.get(token, 0.0) - 2.0)

            # Ingest as high-weight sample
            self.learn_sample(target, new_is_danger, weight=4.0)

        elif feedback_type == "confirm":
            # Reinforce existing model beliefs
            boost_val = 1.5 if new_is_danger else -1.5
            for token in feats.keys():
                self.feedback_boosts[token] = self.feedback_boosts.get(token, 0.0) + boost_val
            self.learn_sample(target, new_is_danger, weight=1.5)

        self.save()
        return {
            "status": "success",
            "feedback_type": feedback_type,
            "target": target[:60],
            "new_is_danger": new_is_danger,
            "samples": self.sample_count,
            "maturity": self.calculate_maturity(),
        }

    def predict(self, text: str, target_type: str = "text") -> Dict[str, Any]:
        """Predicts AI Threat Probability, confidence, and contributing token features."""
        key = self._make_key(text)

        # Check explicit exact override first
        if key in self.user_overrides:
            ov = self.user_overrides[key]
            is_danger = ov["is_danger"]
            danger_score = 98.0 if is_danger else 2.0
            safe_score = 100.0 - danger_score
            return {
                "ai_threat_score": danger_score,
                "ai_safe_score": safe_score,
                "predicted_label": "Danger" if is_danger else "Safe",
                "confidence": 98.0,
                "is_overridden": True,
                "top_tokens": [("user_trained_override", +5.0 if is_danger else -5.0, "Override")],
                "sample_count": self.sample_count,
                "maturity": self.calculate_maturity(),
                "summary": f"User-Trained AI Memory: Direct override active ({'Threat' if is_danger else 'Safe'})",
            }

        feats = extract_features(text, target_type=target_type)
        if not feats:
            return {
                "ai_threat_score": 5.0,
                "ai_safe_score": 95.0,
                "predicted_label": "Safe",
                "confidence": 70.0,
                "is_overridden": False,
                "top_tokens": [],
                "sample_count": self.sample_count,
                "maturity": self.calculate_maturity(),
                "summary": "Baseline profile (minimal features)",
            }

        # Naive Bayes Log-Odds scoring with TF-IDF smoothing
        t_total = max(1.0, float(self.threat_count))
        s_total = max(1.0, float(self.safe_count))
        total_docs = max(2.0, float(self.sample_count))

        # Prior log odds: log(P(threat) / P(safe))
        prior_threat = (t_total + 1.0) / (total_docs + 2.0)
        prior_safe = (s_total + 1.0) / (total_docs + 2.0)
        log_odds = math.log(prior_threat / prior_safe)

        alpha = 0.5  # Laplace smoothing
        token_contributions: List[Tuple[str, float, str]] = []

        for token, count in feats.items():
            # Check for direct feedback boost
            boost = self.feedback_boosts.get(token, 0.0)

            # Frequency counts with smoothing
            t_count = self.token_threat_counts.get(token, 0.0)
            s_count = self.token_safe_counts.get(token, 0.0)

            # Probabilities P(token | Threat) and P(token | Safe)
            p_t = (t_count + alpha) / (t_total + 2.0 * alpha)
            p_s = (s_count + alpha) / (s_total + 2.0 * alpha)

            token_log_odds = math.log(p_t / p_s)

            # TF-IDF factor
            df = self.token_doc_freq.get(token, 1)
            idf = math.log(1.0 + (total_docs / (1.0 + df)))
            tf = math.log(1.0 + count)

            token_weight = (token_log_odds * (0.8 + 0.4 * idf) * tf) + boost
            log_odds += token_weight

            impact_label = "Danger" if token_weight > 0 else "Safe"
            token_contributions.append((token, round(token_weight, 2), impact_label))

        # Convert accumulated log-odds to probability via Sigmoid
        # Sigmoid(z) = 1 / (1 + exp(-z))
        clipped_z = max(-10.0, min(10.0, log_odds))
        p_threat = 1.0 / (1.0 + math.exp(-clipped_z))
        threat_pct = round(p_threat * 100.0, 1)
        safe_pct = round(100.0 - threat_pct, 1)

        # Confidence metric (distance from decision boundary + sample maturity)
        margin = abs(p_threat - 0.5) * 2.0  # 0.0 to 1.0
        mat = self.calculate_maturity()
        confidence = round(min(99.0, max(55.0, 50.0 + (margin * 35.0) + (mat * 0.15))), 1)

        # Sort top contributing tokens by absolute influence
        token_contributions.sort(key=lambda x: abs(x[1]), reverse=True)
        top_tokens = token_contributions[:6]

        predicted_label = "Danger" if threat_pct >= 50.0 else "Safe"

        return {
            "ai_threat_score": threat_pct,
            "ai_safe_score": safe_pct,
            "predicted_label": predicted_label,
            "confidence": confidence,
            "is_overridden": False,
            "top_tokens": top_tokens,
            "sample_count": self.sample_count,
            "maturity": mat,
            "summary": (
                f"🧠 AI Adaptive Model: {predicted_label} ({threat_pct}% Threat Probability) • "
                f"Trained on {self.sample_count} Samples • Confidence {confidence}%"
            ),
        }

    def get_status_summary(self) -> Dict[str, Any]:
        """Returns metadata for the top header AI status panel."""
        mat = self.calculate_maturity()
        status_text = f"🧠 AI Model: Active | Trained on {self.sample_count} History Samples | Model Confidence/Maturity: {mat}%"
        return {
            "is_active": True,
            "sample_count": self.sample_count,
            "threat_count": self.threat_count,
            "safe_count": self.safe_count,
            "maturity": mat,
            "overrides_count": len(self.user_overrides),
            "status_text": status_text,
        }


# Global singleton instance for detector and app
_GLOBAL_AI_MODEL: Optional[AdaptiveThreatModel] = None


def get_ai_engine() -> AdaptiveThreatModel:
    """Returns or initializes the singleton Adaptive Threat AI Model."""
    global _GLOBAL_AI_MODEL
    if _GLOBAL_AI_MODEL is None:
        _GLOBAL_AI_MODEL = AdaptiveThreatModel()
        # Seed from scan_history.json if empty or fresh
        if _GLOBAL_AI_MODEL.sample_count == 0 and HISTORY_FILE.exists():
            try:
                with open(HISTORY_FILE, "r", encoding="utf-8") as f:
                    history = json.load(f)
                    if isinstance(history, list) and history:
                        _GLOBAL_AI_MODEL.train_from_history(history)
            except Exception as e:
                print(f"[AdaptiveThreatModel] Seed history notice: {e}")
    return _GLOBAL_AI_MODEL
