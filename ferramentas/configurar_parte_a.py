"""
configurar_parte_a.py - aplica a Parte A do Trabalho 3 (A1 a A6) pela Admin REST API do Keycloak.

Escrito pela equipe; reproduz exatamente os passos de tela do roteiro, para que o ambiente
possa ser recriado do zero (docker compose down -v && docker compose up -d) em minutos.
Sem dependencias externas (Python 3.8+). Use SOMENTE contra o ambiente local.

    python ferramentas/configurar_parte_a.py

Os segredos gerados pelo Keycloak sao gravados em .segredos.env (fora do Git, ver .gitignore).
"""
import json
import socket
import urllib.error
import urllib.parse
import urllib.request

# O Python no Windows nao resolve *.localhost (navegador e curl resolvem). Em vez de editar o
# arquivo hosts, o script aponta *.localhost para 127.0.0.1; o cabecalho Host continua correto.
_getaddrinfo = socket.getaddrinfo
socket.getaddrinfo = lambda host, *a, **k: _getaddrinfo(
    "127.0.0.1" if str(host).endswith(".localhost") else host, *a, **k)

IDP = "http://idp.localhost:8081"
BROKER = "http://broker.localhost:8080"
ADMIN_IDP = ("admin", "admin-idp")
ADMIN_BROKER = ("admin", "admin-broker")

USUARIOS = [
    # usuario, nome, sobrenome, e-mail, matricula, vinculo, senha
    ("ana", "Ana", "Aluna", "ana@univali.lab", "2026001", "discente", "Senha#Ana2026"),
    ("bruno", "Bruno", "Bolsista", "bruno@univali.lab", "2026002", "discente", "Senha#Bruno2026"),
    ("carla", "Carla", "Docente", "carla@univali.lab", "9000001", "docente", "Senha#Carla2026"),
]


class Admin:
    """Cliente minimo da Admin REST API de um Keycloak."""

    def __init__(self, base, credenciais):
        self.base = base
        dados = urllib.parse.urlencode({
            "client_id": "admin-cli", "grant_type": "password",
            "username": credenciais[0], "password": credenciais[1],
        }).encode()
        resp = urllib.request.urlopen(f"{base}/realms/master/protocol/openid-connect/token", dados)
        self.token = json.load(resp)["access_token"]

    def req(self, metodo, caminho, corpo=None, ok_conflito=True):
        url = f"{self.base}/admin/realms{caminho}"
        dados = json.dumps(corpo).encode() if corpo is not None else None
        r = urllib.request.Request(url, data=dados, method=metodo)
        r.add_header("Authorization", f"Bearer {self.token}")
        if dados is not None:
            r.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(r) as resp:
                texto = resp.read().decode()
                return json.loads(texto) if texto else None
        except urllib.error.HTTPError as e:
            if e.code == 409 and ok_conflito:
                print(f"   (ja existe: {caminho})")
                return None
            raise SystemExit(f"ERRO {e.code} em {metodo} {url}: {e.read().decode()}")

    def id_cliente(self, realm, client_id):
        return self.req("GET", f"/{realm}/clients?clientId={client_id}")[0]["id"]

    def segredo(self, realm, client_id):
        return self.req("GET", f"/{realm}/clients/{self.id_cliente(realm, client_id)}/client-secret")["value"]


def mapper_atributo(nome, introspeccao=True):
    return {
        "name": nome, "protocol": "openid-connect", "protocolMapper": "oidc-usermodel-attribute-mapper",
        "config": {
            "user.attribute": nome, "claim.name": nome, "jsonType.label": "String",
            "id.token.claim": "true", "access.token.claim": "true", "userinfo.token.claim": "true",
            "introspection.token.claim": "true" if introspeccao else "false",
        },
    }


def criar_realm(adm, nome, exibicao):
    adm.req("POST", "", {"realm": nome, "displayName": exibicao, "enabled": True})
    # Unmanaged attributes = Enabled (Realm settings > General)
    perfil = adm.req("GET", f"/{nome}/users/profile")
    perfil["unmanagedAttributePolicy"] = "ENABLED"
    adm.req("PUT", f"/{nome}/users/profile", perfil)
    # Eventos de usuario e de administracao (rastreabilidade / nao repudio, Secao 10)
    adm.req("PUT", f"/{nome}/events/config", {
        "eventsEnabled": True, "eventsExpiration": 604800, "eventsListeners": ["jboss-logging"],
        "adminEventsEnabled": True, "adminEventsDetailsEnabled": True,
    })


def main():
    # ------------------------------------------------------------ IdP de origem
    print("== IdP de origem (idp.localhost:8081)")
    idp = Admin(IDP, ADMIN_IDP)

    print("A1. realm univali + usuarios")
    criar_realm(idp, "univali", "Universidade (IdP de origem)")
    for u, nome, sobrenome, email, mat, vinc, senha in USUARIOS:
        idp.req("POST", "/univali/users", {
            "username": u, "firstName": nome, "lastName": sobrenome, "email": email,
            "emailVerified": True, "enabled": True,
            "attributes": {"matricula": [mat], "vinculo": [vinc]},
            "credentials": [{"type": "password", "value": senha, "temporary": False}],
        })
        print(f"   usuario {u} ({vinc})")

    print("A2. cliente portal-broker")
    idp.req("POST", "/univali/clients", {
        "clientId": "portal-broker", "name": "Portal Parceiro (broker)", "protocol": "openid-connect",
        "publicClient": False, "standardFlowEnabled": True, "directAccessGrantsEnabled": False,
        "implicitFlowEnabled": False, "serviceAccountsEnabled": False,
        "redirectUris": [f"{BROKER}/realms/portal/broker/univali/endpoint"],
        "webOrigins": [], "attributes": {"pkce.code.challenge.method": "S256"},
        "protocolMappers": [mapper_atributo("matricula"), mapper_atributo("vinculo")],
    })
    segredo_broker = idp.segredo("univali", "portal-broker")

    # ------------------------------------------------------------ Broker
    print("== Broker (broker.localhost:8080)")
    brk = Admin(BROKER, ADMIN_BROKER)

    print("A3. realm portal, papeis usuario/gestor, papel padrao")
    criar_realm(brk, "portal", "Portal Parceiro (broker)")
    for papel in ("usuario", "gestor"):
        brk.req("POST", "/portal/roles", {"name": papel})
    usuario = brk.req("GET", "/portal/roles/usuario")
    brk.req("POST", "/portal/roles/default-roles-portal/composites", [usuario])

    print("A4. identity provider univali (descoberta OIDC)")
    descoberta = brk.req("POST", "/portal/identity-provider/import-config", {
        "providerId": "oidc",
        "fromUrl": f"{IDP}/realms/univali/.well-known/openid-configuration",
    })
    config = dict(descoberta)
    config.update({
        "clientId": "portal-broker", "clientSecret": segredo_broker,
        "clientAuthMethod": "client_secret_post",
        "pkceEnabled": "true", "pkceMethod": "S256",
        "validateSignature": "true", "useJwksUrl": "true",
        "defaultScope": "openid profile email", "syncMode": "FORCE",
    })
    brk.req("POST", "/portal/identity-provider/instances", {
        "alias": "univali", "displayName": "Entrar com a Universidade", "providerId": "oidc",
        "enabled": True, "trustEmail": False, "storeToken": False,
        "firstBrokerLoginFlowAlias": "first broker login", "config": config,
    })
    print(f"   issuer importado: {config.get('issuer')}")

    print("A5. mappers do provedor")
    for nome, tipo, cfg in [
        ("importa-matricula", "oidc-user-attribute-idp-mapper", {"claim": "matricula", "user.attribute": "matricula"}),
        ("importa-vinculo", "oidc-user-attribute-idp-mapper", {"claim": "vinculo", "user.attribute": "vinculo"}),
        ("docente-vira-gestor", "oidc-role-idp-mapper", {"claim": "vinculo", "claim.value": "docente", "role": "gestor"}),
    ]:
        cfg["syncMode"] = "INHERIT"
        brk.req("POST", "/portal/identity-provider/instances/univali/mappers", {
            "name": nome, "identityProviderAlias": "univali", "identityProviderMapper": tipo, "config": cfg,
        })
        print(f"   {nome}")

    print("A6. clientes cliente-teste e api-notas")
    brk.req("POST", "/portal/clients", {
        "clientId": "api-notas", "name": "API de notas (servidor de recursos)", "protocol": "openid-connect",
        "publicClient": False, "standardFlowEnabled": False, "directAccessGrantsEnabled": False,
        "implicitFlowEnabled": False, "serviceAccountsEnabled": False,
        "attributes": {"oauth2.device.authorization.grant.enabled": "false"},
    })
    brk.req("POST", "/portal/clients", {
        "clientId": "cliente-teste", "name": "Cliente de teste (curl)", "protocol": "openid-connect",
        "publicClient": False, "standardFlowEnabled": True, "directAccessGrantsEnabled": False,
        "implicitFlowEnabled": False, "serviceAccountsEnabled": False,
        "redirectUris": ["http://localhost:9999/callback"], "webOrigins": [],
        "attributes": {"pkce.code.challenge.method": "S256",
                       "oauth2.device.authorization.grant.enabled": "true"},
        "protocolMappers": [
            mapper_atributo("matricula"),
            {"name": "audiencia-api-notas", "protocol": "openid-connect", "protocolMapper": "oidc-audience-mapper",
             "config": {"included.client.audience": "api-notas", "access.token.claim": "true",
                        "id.token.claim": "false", "introspection.token.claim": "true"}},
            {"name": "origem-da-credencial", "protocol": "openid-connect",
             "protocolMapper": "oidc-usersessionmodel-note-mapper",
             "config": {"user.session.note": "identity_provider", "claim.name": "identity_provider",
                        "jsonType.label": "String", "id.token.claim": "true", "access.token.claim": "true",
                        "introspection.token.claim": "true"}},
        ],
    })

    with open(".segredos.env", "w", encoding="utf-8") as f:
        f.write(f"SEGREDO='{brk.segredo('portal', 'cliente-teste')}'\n")
        f.write(f"SEGREDO_API='{brk.segredo('portal', 'api-notas')}'\n")
        f.write(f"SEGREDO_PORTAL_BROKER='{segredo_broker}'\n")
    print("Segredos gravados em .segredos.env (NAO versionar). Parte A concluida.")


if __name__ == "__main__":
    main()
