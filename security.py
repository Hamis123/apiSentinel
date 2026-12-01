import re
import uuid


SQLI_PAYLOADS = [
    "' OR '1'='1",
    "' OR 1=1--",
    "'; DROP TABLE users;--",
    "' UNION SELECT NULL,NULL,NULL--",
]
XSS_PAYLOADS = [
    "<script>alert(1)</script>",
    "\"><img src=x onerror=alert(1)>",
]
TRAVERSAL_PAYLOADS = ["../../etc/passwd", "..\\..\\windows\\system32\\drivers\\etc\\hosts"]


def build_scenarios(target, rate_count=25):

   
    base = target["base_url"].rstrip("/")
    path = target.get("path", "/")
    url = base + path
    method = target.get("method", "GET").upper()
    headers = dict(target.get("headers") or {})
    params = dict(target.get("params") or {})
    body = target.get("json")
    token = target.get("auth_token")
    cases = []

    def add(name, category, req_overrides, hint=""):
        rid = str(uuid.uuid4())[:8]
        req = {
            "method": method,
            "url": url,
            "headers": dict(headers),
            "params": dict(params),
            "json": body,
            "timeout": 15.0,
        }
        req.update(req_overrides or {})
        cases.append({
            "id": rid,
            "name": name,
            "category": category,
            "request": req,
            "vuln_hint": hint,
        })

    # 1. Baseline normal request
    if token:
        h = dict(headers); h["Authorization"] = f"Bearer {token}"
        add("Référence (authentifié)", "baseline", {"headers": h}, "reference")
    else:
        add("Référence (sans jeton)", "baseline", {}, "reference")

    # 2. No authentication
    add("Sans authentification", "auth", {"headers": {k: v for k, v in headers.items() if k.lower() != "authorization"}}, "missing_auth")

    # 3. Invalid token
    h = dict(headers); h["Authorization"] = "Bearer invalid.token.value"
    add("Jeton invalide ou expiré", "auth", {"headers": h}, "token_bypass_invalid")

    # 4. Empty bearer
    h = dict(headers); h["Authorization"] = "Bearer "
    add("Jeton Bearer vide", "auth", {"headers": h}, "token_bypass_empty")

    # 5. IDOR: tweak path id
    idor_url = url
    # try increment trailing numeric id
    m = re.search(r"/(\d+)(/?$)", url)
    if m:
        nid = str(int(m.group(1)) + 1)
        idor_url = url[:m.start(1)] + nid + url[m.end(1):]
        if token:
            h = dict(headers); h["Authorization"] = f"Bearer {token}"
        else:
            h = dict(headers)
        add("IDOR (identifiant incrémenté)", "access", {"url": idor_url, "headers": h}, "idor")
    else:
        add("IDOR (variante de chemin)", "access", {"url": url + "/99999"}, "idor")

    # 6. SQL injection in query params
    for i, payload in enumerate(SQLI_PAYLOADS):
        p = dict(params)
        # inject into first param or 'q'/'search'/'id'
        key = "q" if "q" in p else ("search" if "search" in p else ("id" if "id" in p else None))
        if key is None:
            p["q"] = payload
        else:
            p[key] = payload
        add(f"Charge SQLi n°{i+1}", "injection", {"params": p}, "sqli")

    for i, payload in enumerate(XSS_PAYLOADS):
        p = dict(params); p.setdefault("q", payload)
        # override q
        p["q"] = payload
        add(f"Charge XSS n°{i+1}", "injection", {"params": p}, "xss")

    for i, payload in enumerate(TRAVERSAL_PAYLOADS):
        p = dict(params); p["file"] = payload
        add(f"Traversée de répertoire n°{i+1}", "injection", {"params": p}, "traversal")

    add("Charge utile surdimensionnée", "validation", {"json": {"data": "A" * 5000}}, "large_payload")

    h = dict(headers); h["Content-Type"] = "text/plain"
    add("Type de contenu incorrect", "validation", {"headers": h, "json": None, "params": params}, "content_type")

    for m2 in ["PUT", "DELETE", "PATCH", "OPTIONS"]:
        if m2 != method:
            add(f"Altération de méthode : {m2}", "access", {"method": m2}, "method_override")

    for i in range(rate_count):
        add(f"Requête de débit n°{i+1}", "ratelimit", {}, "rate_flood")

    return cases


def _has_sensitive(body):
    low = (body or "").lower()
    keys = ["password", "passwd", "secret", "api_key", "apikey", "access_token",
            "auth_token", "private_key", "ssn", "credit_card", "passwd_hash"]
    return [k for k in keys if k in low]


def detect(case, response):
    name = case["name"]
    cat = case["category"]
    hint = case.get("vuln_hint", "")
    status = response.get("status_code")
    body = response.get("body") or ""
    error = response.get("error")

    if error:
        return None

    sens = _has_sensitive(body)
    if sens and status and 200 <= status < 300:
        return {
            "scenario": name,
            "category": "Divulgation d'informations",
            "severity": "High",
            "evidence": f"La réponse contient des champs sensibles : {', '.join(sens)}",
            "recommendation": "Supprimez les données sensibles des réponses de l'API (DTO, filtrage de champs) et n'exposez jamais mots de passe, jetons, secrets ou données personnelles.",
        }

    if "auth" in cat or "token_bypass" in hint or "missing_auth" in hint:
        if status is not None and 200 <= status < 300:
            critique = hint in ("token_bypass_invalid", "token_bypass_empty")
            return {
                "scenario": name,
                "category": "Authentification défaillante",
                "severity": "Critical" if critique else "High",
                "evidence": f"L'endpoint protégé a répondu HTTP {status} sans authentification valide.",
                "recommendation": "Imposez l'authentification sur tous les endpoints protégés, validez les jetons (signature, expiration, émetteur) et répondez 401 aux jetons absents ou invalides.",
            }

    if "access" in cat:
        if hint == "idor" and status is not None and 200 <= status < 300:
            return {
                "scenario": name,
                "category": "Contrôle d'accès défaillant (IDOR)",
                "severity": "High",
                "evidence": f"L'accès à l'identifiant d'une autre ressource a répondu HTTP {status} avec des données.",
                "recommendation": "Vérifiez l'autorisation au niveau de l'objet : contrôlez que l'utilisateur authentifié possède bien la ressource demandée avant de la renvoyer.",
            }
        if hint == "method_override" and status is not None and 200 <= status < 300:
            return {
                "scenario": name,
                "category": "Contrôle d'accès défaillant",
                "severity": "Medium",
                "evidence": f"L'endpoint a accepté la méthode {case['request'].get('method')} (HTTP {status}).",
                "recommendation": "Restreignez les méthodes HTTP autorisées par route et renvoyez 405 pour les méthodes non prises en charge.",
            }

    if "injection" in cat:
        if hint == "sqli":
            if "sql" in body.lower() or "syntax" in body.lower() or (status is not None and status >= 500):
                return {
                    "scenario": name,
                    "category": "Injection (SQLi)",
                    "severity": "Critical",
                    "evidence": f"Erreur SQL ou erreur serveur (HTTP {status}) déclenchée par la charge utile.",
                    "recommendation": "Utilisez des requêtes paramétrées ou un ORM, validez et assainissez les entrées, et n'exposez pas les erreurs de la base.",
                }
            if status is not None and 200 <= status < 300:
                return {
                    "scenario": name,
                    "category": "Injection (SQLi) — potentielle",
                    "severity": "Medium",
                    "evidence": f"La charge d'injection a été acceptée (HTTP {status}) sans rejet.",
                    "recommendation": "Validez strictement les entrées, utilisez des requêtes paramétrées et rejetez les charges suspectes.",
                }
        if hint == "xss":
            if "<script>" in body or "onerror=" in body.lower():
                return {
                    "scenario": name,
                    "category": "Cross-Site Scripting (XSS)",
                    "severity": "High",
                    "evidence": "La charge utile est reflétée sans encodage dans la réponse.",
                    "recommendation": "Encodez les sorties, validez les entrées et définissez une politique Content-Security-Policy.",
                }
        if hint == "traversal":
            if status is not None and 200 <= status < 300 and ("root:" in body or "passwd" in body.lower()):
                return {
                    "scenario": name,
                    "category": "Traversée de répertoire",
                    "severity": "High",
                    "evidence": "Le contenu d'un fichier a fuité via la charge de traversée.",
                    "recommendation": "Validez et normalisez les chemins de fichiers, et restreignez l'accès au répertoire autorisé.",
                }

    if "validation" in cat:
        if hint == "large_payload" and status is not None and 200 <= status < 300:
            return {
                "scenario": name,
                "category": "Validation des entrées insuffisante",
                "severity": "Medium",
                "evidence": f"Une charge utile surdimensionnée a été acceptée (HTTP {status}).",
                "recommendation": "Imposez des limites de taille des requêtes et une validation stricte du schéma (Pydantic).",
            }
        if hint == "content_type" and status is not None and 200 <= status < 300:
            return {
                "scenario": name,
                "category": "Validation des entrées insuffisante",
                "severity": "Low",
                "evidence": f"L'endpoint a accepté un Content-Type incorrect (HTTP {status}).",
                "recommendation": "Contrôlez le Content-Type et rejetez les requêtes mal formées.",
            }

    return None


def rate_limit_finding(rate_results):
    total = len(rate_results)
    limited = sum(1 for r in rate_results if r.get("status_code") == 429)
    if total >= 10 and limited == 0:
        return {
            "scenario": f"Flot de requêtes ({total} requêtes)",
            "category": "Limitation de débit insuffisante",
            "severity": "Medium",
            "evidence": f"Aucun code 429 renvoyé sur {total} requêtes rapides.",
            "recommendation": "Mettez en place une limitation de débit par IP et par utilisateur (par exemple slowapi) avec des réponses 429.",
        }
    if limited > 0:
        return None
    return None
