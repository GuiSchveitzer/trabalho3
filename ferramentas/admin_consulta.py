"""admin_consulta.py - consultas de evidencia na Admin REST API (somente leitura).
   python ferramentas/admin_consulta.py tempos|contas|eventos"""
import json, socket, sys, urllib.parse, urllib.request
g = socket.getaddrinfo
socket.getaddrinfo = lambda h, *a, **k: g("127.0.0.1" if str(h).endswith(".localhost") else h, *a, **k)
ALVOS = {"portal": ("http://broker.localhost:8080", "admin-broker"), "univali": ("http://idp.localhost:8081", "admin-idp")}

def get(realm, caminho):
    base, senha = ALVOS[realm]
    t = json.load(urllib.request.urlopen(base + "/realms/master/protocol/openid-connect/token", urllib.parse.urlencode(
        {"client_id": "admin-cli", "grant_type": "password", "username": "admin", "password": senha}).encode()))["access_token"]
    return json.load(urllib.request.urlopen(urllib.request.Request(
        f"{base}/admin/realms/{realm}{caminho}", headers={"Authorization": "Bearer " + t})))

acao = sys.argv[1]
if acao == "tempos":
    r = get("portal", "")
    for k in ["accessCodeLifespan", "accessCodeLifespanLogin", "accessCodeLifespanUserAction", "accessTokenLifespan",
              "ssoSessionIdleTimeout", "ssoSessionMaxLifespan", "clientSessionIdleTimeout", "oauth2DeviceCodeLifespan",
              "oauth2DevicePollingInterval", "revokeRefreshToken"]:
        print(f"{k}: {r.get(k)}")
elif acao == "contas":
    for u in get("portal", "/users"):
        i = u["id"]
        print(f"{u['username']}: emailVerified={u['emailVerified']} atributos={u.get('attributes')} "
              f"links={[(l['identityProvider'], l['userName']) for l in get('portal', f'/users/{i}/federated-identity')]} "
              f"credenciais={[c['type'] for c in get('portal', f'/users/{i}/credentials')]} "
              f"papeis={[x['name'] for x in get('portal', f'/users/{i}/role-mappings/realm')]}")
elif acao == "eventos":
    realm = sys.argv[2] if len(sys.argv) > 2 else "portal"
    for e in reversed(get(realm, "/events?max=" + (sys.argv[3] if len(sys.argv) > 3 else "40"))):
        d = e.get("details", {})
        print(e["time"], e["type"], e.get("clientId"), e.get("error", ""), {k: d[k] for k in d if k in ("username", "identity_provider", "code_id", "reason", "redirect_uri")})
