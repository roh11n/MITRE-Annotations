"""
NLP Engine for TH-Agent v3
TF-IDF TTP mapping, behavioral extraction, IOC extraction, entity recognition
"""

import re
import math
import numpy as np
from collections import Counter, defaultdict
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

STOPWORDS = {
    "a", "an", "the", "and", "or", "but", "in", "on", "at", "to", "for",
    "of", "with", "by", "from", "is", "was", "are", "were", "be", "been",
    "being", "have", "has", "had", "do", "does", "did", "will", "would",
    "could", "should", "may", "might", "shall", "can", "need", "that",
    "this", "these", "those", "it", "its", "they", "their", "there",
    "then", "than", "when", "where", "which", "who", "what", "how",
    "if", "not", "no", "as", "so", "we", "he", "she", "i", "you",
    "us", "our", "your", "also", "into", "over", "after", "through",
    "during", "including", "until", "while", "each", "few", "more",
    "most", "other", "some", "such", "new", "just", "only", "because",
    "about", "against", "between", "out", "up",
}

SEC_KEYWORDS = {
    "execution": [
        "powershell", "cmd", "execute", "run", "launch", "spawn",
        "shell", "script", "command", "process", "invoke", "iex",
        "wscript", "cscript", "mshta", "bash",
    ],
    "persistence": [
        "registry", "run key", "startup", "scheduled task", "schtask",
        "service", "autorun", "persistence", "logon",
    ],
    "defense_evasion": [
        "obfuscat", "encod", "base64", "encrypt", "pack", "hollow",
        "inject", "masquerad", "rename", "certutil", "regsvr32",
        "rundll32", "lolbin", "living off", "bypass", "disable", "tamper",
    ],
    "credential": [
        "mimikatz", "credential", "password", "hash", "lsass", "sam",
        "ntds", "kerberos", "dump", "harvest", "steal",
    ],
    "discovery": [
        "recon", "enum", "scan", "nmap", "whoami", "ipconfig",
        "systeminfo", "netstat", "tasklist", "nltest",
    ],
    "lateral": [
        "lateral", "psexec", "wmi", "dcom", "rdp", "smb",
        "pass the hash", "pth", "pivot", "move",
    ],
    "collection": [
        "collect", "exfiltrat", "steal", "keylog", "screenshot",
        "clipboard", "archive", "compress", "stage",
    ],
    "c2": [
        "c2", "c&c", "command and control", "beacon", "cobalt strike",
        "cobaltstrike", "metasploit", "empire", "brute ratel",
        "dns tunnel", "http tunnel", "callback", "implant", "rat",
    ],
    "impact": [
        "ransomware", "encrypt", "wipe", "destroy", "disrupt",
        "delete", "corrupt", "lock", "bitlocker", "ransom",
    ],
    "initial_access": [
        "phishing", "spear", "exploit", "vulnerability", "cve",
        "zero day", "0day", "drive by", "watering hole",
        "supply chain", "macro", "attachment",
    ],
}

MITRE_CORPUS = {
    "T1059.001": "powershell execution command line script encoded invoke expression download string web client bypass",
    "T1059.003": "cmd command line windows command shell batch script execute",
    "T1059.005": "vbscript visual basic wscript cscript script execute macro",
    "T1027":     "obfuscation encoded base64 encrypted packed compressed payload hide defense evasion",
    "T1055":     "process injection dll inject remote thread code inject hollowing writeprocessmemory virtualalloc createremotethread",
    "T1003.001": "lsass memory credential dump mimikatz procdump sekurlsa comsvcs minidump",
    "T1003.003": "ntds domain controller active directory credential dump ntdsutil",
    "T1071.001": "c2 http https web command control beacon callback checkin",
    "T1105":     "ingress tool transfer download payload delivery dropper stager certutil bitsadmin",
    "T1047":     "wmi windows management instrumentation lateral execute remote process wmic",
    "T1053.005": "scheduled task persistence schtask create run startup recurring",
    "T1547.001": "registry run key persistence startup autorun hkcu hklm currentversion",
    "T1543.003": "windows service create modify persistence malicious service sc create",
    "T1021.002": "smb lateral movement admin share file transfer net use c$ admin$",
    "T1021.001": "rdp remote desktop lateral movement credential login mstsc",
    "T1021.006": "winrm powershell remoting lateral movement remote execute invoke-command",
    "T1218":     "regsvr32 mshta rundll32 certutil lolbin proxy execute dll bypass signed binary",
    "T1562.001": "disable security tool antivirus edr tamper defense impair set-mppreference",
    "T1082":     "system information discovery os version hardware hostname systeminfo",
    "T1018":     "remote system discovery net view nltest domain enumeration",
    "T1016":     "network configuration discovery ipconfig route arp netstat",
    "T1486":     "data encrypted impact ransomware encrypt files ransom note vssadmin delete shadows",
    "T1490":     "inhibit recovery shadow copy vssadmin wbadmin delete backup bcdedit recoveryenabled",
    "T1489":     "service stop sc stop net stop shutdown impact",
    "T1566.001": "spear phishing attachment email malicious macro document lure weaponized",
    "T1190":     "exploit public facing application vulnerability web server rce zero day",
    "T1136":     "create account local domain persistence new user net user add",
    "T1548.002": "bypass uac user account control privilege escalation fodhelper eventvwr",
    "T1041":     "exfiltration c2 channel data theft send out upload",
}

MITRE_NAMES = {
    "T1059.001": ("PowerShell", "Execution"),
    "T1059.003": ("Windows Command Shell", "Execution"),
    "T1059.005": ("Visual Basic", "Execution"),
    "T1047":     ("WMI", "Execution"),
    "T1053.005": ("Scheduled Task", "Persistence"),
    "T1547.001": ("Registry Run Keys", "Persistence"),
    "T1543.003": ("Windows Service", "Persistence"),
    "T1136":     ("Create Account", "Persistence"),
    "T1548.002": ("Bypass UAC", "Privilege Escalation"),
    "T1055":     ("Process Injection", "Defense Evasion"),
    "T1218":     ("Signed Binary Proxy", "Defense Evasion"),
    "T1562.001": ("Disable Security Tools", "Defense Evasion"),
    "T1027":     ("Obfuscation", "Defense Evasion"),
    "T1003.001": ("LSASS Memory", "Credential Access"),
    "T1003.003": ("NTDS", "Credential Access"),
    "T1082":     ("System Info Discovery", "Discovery"),
    "T1018":     ("Remote System Discovery", "Discovery"),
    "T1016":     ("Network Config Discovery", "Discovery"),
    "T1021.002": ("SMB Admin Shares", "Lateral Movement"),
    "T1021.001": ("RDP", "Lateral Movement"),
    "T1021.006": ("WinRM", "Lateral Movement"),
    "T1105":     ("Ingress Tool Transfer", "Command and Control"),
    "T1071.001": ("Web Protocols C2", "Command and Control"),
    "T1041":     ("Exfiltration Over C2", "Exfiltration"),
    "T1486":     ("Data Encrypted for Impact", "Impact"),
    "T1490":     ("Inhibit System Recovery", "Impact"),
    "T1489":     ("Service Stop", "Impact"),
    "T1566.001": ("Spearphishing Attachment", "Initial Access"),
    "T1190":     ("Exploit Public-Facing App", "Initial Access"),
}

_TFIDF_VEC = None
_TFIDF_MAT = None
_MITRE_KEYS = list(MITRE_CORPUS.keys())


def _get_tfidf():
    global _TFIDF_VEC, _TFIDF_MAT
    if _TFIDF_VEC is None:
        _TFIDF_VEC = TfidfVectorizer(ngram_range=(1, 2), min_df=1, sublinear_tf=True)
        _TFIDF_MAT = _TFIDF_VEC.fit_transform(list(MITRE_CORPUS.values()))
    return _TFIDF_VEC, _TFIDF_MAT


def tokenize(text):
    text = text.lower()
    text = re.sub(r"[^a-z0-9\s\-_\.]", " ", text)
    tokens = re.findall(r"\b[a-z][a-z0-9\-_\.]{2,}\b", text)
    return [t for t in tokens if t not in STOPWORDS]


def bigrams(tokens):
    return [f"{tokens[i]} {tokens[i + 1]}" for i in range(len(tokens) - 1)]


def nlp_map_ttps(text, top_n=10, threshold=0.10):
    vec, mat = _get_tfidf()
    tokens = tokenize(text)
    query = " ".join(tokens + bigrams(tokens))
    if not query.strip():
        return []
    try:
        q_vec = vec.transform([query])
        scores = cosine_similarity(q_vec, mat)[0]
        ranked = sorted(zip(_MITRE_KEYS, scores.tolist()), key=lambda x: x[1], reverse=True)
        return [(tid, round(score, 3)) for tid, score in ranked if score >= threshold][:top_n]
    except Exception:
        return []


def nlp_score_categories(text):
    tokens_set = set(tokenize(text))
    text_lower = text.lower()
    scores = {}
    for cat, keywords in SEC_KEYWORDS.items():
        matched = []
        for kw in keywords:
            if " " in kw:
                if kw in text_lower:
                    matched.append(kw)
            elif kw in tokens_set or any(kw in t for t in tokens_set):
                matched.append(kw)
        if matched:
            scores[cat] = {"count": len(matched), "keywords": list(set(matched))}
    return dict(sorted(scores.items(), key=lambda x: x[1]["count"], reverse=True))


BEHAVIOR_TRIGGERS = re.compile(
    r"\b(used?|leverag|executed?|deployed?|delivered?|download|dropp|injected?|"
    r"establish|maintain|harvest|exfiltrat|bypass|disabl|tamper|"
    r"spawn|launch|install|creat|modif|delet|encrypt|persist|pivot|"
    r"move|steal|dump|extract|enum|scan|recon|phish|exploit)\w*\b",
    re.IGNORECASE,
)


def nlp_extract_behaviors(text):
    sentences = re.split(r"(?<=[.!?])\s+|(?<=\n)", text)
    behaviors = []
    seen = set()
    for sent in sentences:
        sent = sent.strip()
        if len(sent) < 20 or len(sent) > 300:
            continue
        if BEHAVIOR_TRIGGERS.search(sent):
            clean = re.sub(r"\s+", " ", sent).strip()
            key = clean[:60].lower()
            if key not in seen:
                seen.add(key)
                behaviors.append(clean)
    return behaviors[:15]


ENTITY_PATTERNS = {
    "malware_tool": [
        r"\b(cobalt\s*strike|cobaltstrike|mimikatz|metasploit|empire|covenant|"
        r"brute\s*ratel|meterpreter|remcos|asyncrat|agent\s*tesla|formbook|"
        r"redline|vidar|raccoon|emotet|trickbot|qakbot|icedid|bazarloader|"
        r"lockbit|blackcat|conti|ryuk|revil|darkside|blackmatter|hive|"
        r"warlock|njrat|nanocore|darkcomet|havoc|sliver|nighthawk)\b",
    ],
    "threat_actor": [
        r"\b(apt\s*\d+|fin\s*\d+|unc\s*\d+|ta\s*\d+|lazarus|cozy\s*bear|"
        r"fancy\s*bear|sandworm|turla|carbanak|silence|gamaredon|"
        r"scattered\s*spider|lapsus|cl0p|lockbit\s*gang|alphv)\b",
    ],
}


def nlp_extract_named_entities(text):
    entities = defaultdict(list)
    text_lower = text.lower()
    for ent_type, patterns in ENTITY_PATTERNS.items():
        for pat in patterns:
            matches = re.findall(pat, text_lower, re.IGNORECASE)
            for m in matches:
                clean = re.sub(r"\s+", " ", m).strip().title()
                if clean not in entities[ent_type]:
                    entities[ent_type].append(clean)
    return dict(entities)


def nlp_keyword_summary(text, top_n=15):
    tokens = tokenize(text)
    if not tokens:
        return []
    tf = Counter(tokens)
    total = len(tokens)
    keywords = []
    for term, freq in tf.most_common(top_n * 3):
        if len(term) < 3:
            continue
        tf_score = freq / total
        idf_score = math.log(1 + total / freq)
        score = tf_score * idf_score
        keywords.append((term, round(score, 4)))
    keywords.sort(key=lambda x: x[1], reverse=True)
    return keywords[:top_n]


IOC_PATTERNS = {
    "ipv4":      r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b",
    "domain":    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+(?:com|net|org|io|co|uk|ru|cn|de|info|biz|xyz|top|site|online)\b",
    "url":       r"https?://[^\s\"'<>]+",
    "md5":       r"\b[0-9a-fA-F]{32}\b",
    "sha256":    r"\b[0-9a-fA-F]{64}\b",
    "email":     r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Z|a-z]{2,}\b",
    "cve":       r"CVE-\d{4}-\d{4,7}",
    "mitre_tid": r"T\d{4}(?:\.\d{3})?",
    "reg_key":   r"(?:HKEY_[A-Z_]+|HKLM|HKCU|HKU)\\[^\s\"'<>;,]+",
}

PRIVATE_IPS = ("127.", "0.", "255.", "192.168.", "10.", "172.16.", "172.17.", "172.18.", "172.19.", "169.254.")


def regex_extract_iocs(text):
    results = {}
    for ioc_type, pat in IOC_PATTERNS.items():
        matches = list(set(re.findall(pat, text, re.IGNORECASE)))
        if ioc_type == "ipv4":
            matches = [ip for ip in matches if not any(ip.startswith(p) for p in PRIVATE_IPS)]
        if matches:
            results[ioc_type] = matches
    return results


def run_full_analysis(text):
    """Run complete NLP pipeline on text, return structured results."""
    tfidf_ttps = nlp_map_ttps(text, top_n=15, threshold=0.08)
    categories = nlp_score_categories(text)
    behaviors = nlp_extract_behaviors(text)
    entities = nlp_extract_named_entities(text)
    keywords = nlp_keyword_summary(text, top_n=12)
    iocs = regex_extract_iocs(text)

    return {
        "tfidf_ttps": tfidf_ttps,
        "categories": categories,
        "behaviors": behaviors,
        "entities": entities,
        "keywords": keywords,
        "iocs": iocs,
    }


def generate_hypotheses(tfidf_ttps, categories):
    """Generate hunting hypotheses from TTP mappings."""
    TEMPLATES = {
        "Execution": "If {n} ({i}) execution is observed ({c}), hunt for suspicious process creation and command-line patterns.",
        "Persistence": "If {n} ({i}) persistence is observed ({c}), hunt for registry, scheduled task, or service modifications.",
        "Defense Evasion": "If {n} ({i}) defense evasion is observed ({c}), hunt for injection, proxy execution, or security tool tampering.",
        "Credential Access": "If {n} ({i}) credential access is observed ({c}), hunt for LSASS access and credential dumping.",
        "Discovery": "If {n} ({i}) discovery is observed ({c}), hunt for enumeration command sequences.",
        "Lateral Movement": "If {n} ({i}) lateral movement is observed ({c}), hunt for remote execution and admin share access.",
        "Command and Control": "If {n} ({i}) C2 is observed ({c}), hunt for beaconing and download activity.",
        "Impact": "If {n} ({i}) impact is observed ({c}), hunt for recovery inhibition and ransomware indicators.",
        "Initial Access": "If {n} ({i}) initial access is observed ({c}), hunt for phishing patterns and exploit activity.",
        "Exfiltration": "If {n} ({i}) exfiltration is observed ({c}), hunt for large outbound data transfers.",
        "Privilege Escalation": "If {n} ({i}) escalation is observed ({c}), hunt for UAC bypass and token manipulation.",
    }

    hypotheses = []
    seen = set()
    for tid, score in tfidf_ttps:
        name, tactic = MITRE_NAMES.get(tid, (tid, "Unknown"))
        tactic_key = tactic.lower().replace(" ", "_")
        cat_boost = 0.1 if tactic_key in categories else 0.0
        conf_score = round(min(score + cat_boost + 0.3, 1.0), 3)
        confidence = "High" if conf_score >= 0.65 else "Medium" if conf_score >= 0.35 else "Low"
        matched_kws = categories.get(tactic_key, {}).get("keywords", [])
        ctx = ", ".join(matched_kws[:5]) if matched_kws else name
        dedup_key = f"{tid}|{tactic}"
        if dedup_key in seen:
            continue
        seen.add(dedup_key)
        template = TEMPLATES.get(tactic, "If {n} ({i}) is observed ({c}), hunt for related behavioral telemetry.")
        hypotheses.append({
            "id": f"{tid}_{tactic_key}",
            "text": template.format(n=name, i=tid, c=ctx),
            "tactic": tactic,
            "technique_id": tid,
            "technique_name": name,
            "confidence": confidence,
            "confidence_score": conf_score,
            "matched_keywords": matched_kws,
            "llm_validation": None,
        })
    hypotheses.sort(key=lambda h: h["confidence_score"], reverse=True)
    return hypotheses
