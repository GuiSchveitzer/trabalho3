<div class="capa" markdown="1">

**UNIVERSIDADE DO VALE DO ITAJAÍ – UNIVALI**<br>
Escola Politécnica · Ciência da Computação<br>
Segurança de Sistemas Computacionais · 2026/2

<br><br><br>

# Trabalho 3 – Federação de Credenciais com Keycloak (OAuth 2.0 / OpenID Connect)

Identity brokering · PKCE · JWT · Testes com curl

<br><br><br>

**Equipe:** Rafael Pinho Medeiros, Guilherme Da Silva Schveitzer, Leandro Rodrigues Marques, Vinicius Faraco Madalena

**Professor:** Ramicés dos Santos Silva

<br><br>

Itajaí, novembro de 2026

</div>

## Resumo

Este relatório documenta a construção e a análise de um cenário de federação de credenciais com dois servidores Keycloak 26.8.2: o IdP de origem da Universidade (realm `univali`), onde a credencial do usuário nasce, e o broker do parceiro (realm `portal`), que confia nesse IdP, importa atributos federados, aplica RBAC próprio e emite os tokens consumidos pelos clientes. Sem escrever aplicação alguma, a equipe exercitou com o `curl` os fluxos Authorization Code + PKCE e Device Authorization Grant (RFC 8628), inspecionou e validou JWTs e usou introspecção (RFC 7662) como servidor de recursos. Todos os resultados esperados pelo roteiro para as Partes A e B foram reproduzidos. O trabalho também relaciona o laboratório com CID, LGPD, OWASP Top 10:2025 e um modelo de ameaças STRIDE do fluxo federado.

**Palavras-chave:** federação de identidade; OpenID Connect; OAuth 2.0; Keycloak; PKCE; JWT.

### Quadro de participação

| Integrante | Parte liderada | Outras tarefas |
|---|---|---|
| Rafael Pinho Medeiros | Parte A – construção da federação | prints do console, exportação dos realms |
| Guilherme Da Silva Schveitzer | Parte B – fluxos com curl | diagrama de sequência, respostas B-Q |
| Leandro Rodrigues Marques | Fundamentação e ambiente | versões e digests, referências |
| Vinicius Faraco Madalena | Conceitos, STRIDE e conclusão | revisão, referências, apresentação |

---

## 1. Introdução

**Objetivo.** Montar localmente uma federação OIDC entre dois provedores de identidade, exercitar os protocolos OAuth 2.0 / OpenID Connect manualmente e analisar as defesas envolvidas.

**Cenário.** A Universidade mantém o cadastro oficial de alunos e docentes no seu IdP. Um parceiro oferece um Portal Acadêmico e precisa autenticar essas pessoas sem guardar suas senhas. O parceiro instala o próprio Keycloak como *identity broker*: ele confia no IdP da Universidade, recebe a identidade federada, aplica as suas regras (papéis, atributos, tempo de sessão) e emite os seus próprios tokens. É o mesmo modelo do gov.br, da CAFe/RNP e do "Entrar com Google".

**Organização.** A Seção 2 traz a fundamentação teórica; a Seção 3, o ambiente; as Seções 4 e 5, as Partes A e B; a Seção 6, os conceitos da disciplina e o modelo STRIDE; a Seção 7, a conclusão.

## 2. Fundamentação teórica

**Gestão de identidades (IAM).** Separa quatro ideias: *identificação* (quem o usuário diz ser — `username`, `sub`), *autenticação* (a prova dessa alegação — senha, OTP), *autorização* (o que ele pode fazer — papéis, escopos) e *federação* (um domínio aceita a autenticação feita por outro com base em uma relação de confiança previamente configurada).

**OAuth 2.0 (RFC 6749)** é um framework de *autorização delegada*: um cliente obtém um *access token* emitido por um servidor de autorização para acessar um servidor de recursos em nome do usuário. **OpenID Connect** adiciona a camada de *autenticação*: o *ID token* (um JWT) informa ao cliente quem é o usuário e como ele se autenticou. No **Authorization Code**, o navegador recebe apenas um código de uso único e curta duração; o cliente troca esse código por tokens no canal de retaguarda. O **PKCE (RFC 7636)** amarra o código a um segredo efêmero (`code_verifier`) do cliente que iniciou o fluxo: no início só trafega o hash (`code_challenge`, método S256), e na troca o cliente prova que conhece o valor original. A RFC 9700 (BCP de segurança do OAuth) torna o PKCE recomendado para todos os clientes e desaconselha o *Resource Owner Password Credentials* (ROPC). O **Device Authorization Grant (RFC 8628)** atende dispositivos sem navegador ou com entrada limitada: o dispositivo exibe um `user_code`, o usuário o autoriza em outro aparelho e o dispositivo consulta periodicamente o endpoint de token.

**JWT (RFC 7519)** é um conjunto de *claims* em JSON codificado em Base64URL, em três partes (cabeçalho, payload e assinatura). Com JWS/RS256, o emissor assina com a chave privada e qualquer um valida com a chave pública publicada no **JWKS**. Decodificar um JWT não é validá-lo: a validação exige verificar a assinatura com uma chave confiável e um algoritmo esperado (nunca o `alg` escolhido pelo próprio token), além de `iss`, `aud` e `exp` (RFC 8725). A **introspecção (RFC 7662)** é a alternativa *online*: o servidor de recursos pergunta ao servidor de autorização se o token está ativo.

**Federação e identity brokering.** No *brokering*, o broker é cliente OIDC do IdP de origem e, ao mesmo tempo, servidor de autorização para os seus próprios clientes. Ele valida o ID token do IdP, importa claims por meio de *mappers*, cria ou vincula uma conta local (*first broker login*) e **reemite** a identidade com a sua própria assinatura. Assim, os clientes do parceiro confiam apenas no broker.

**MFA e níveis de garantia.** O NIST SP 800-63-4 define níveis de garantia de autenticação (AAL1 a AAL3): AAL1 aceita um único fator; AAL2 exige dois fatores distintos; AAL3 exige autenticador criptográfico resistente a *phishing* e vinculado a hardware. Em federações, os claims `acr`/`amr` comunicam ao consumidor como a autenticação ocorreu.

**Ataques a IAM.** Adulteração de token e `alg: none` (CWE-347), reuso de code (CWE-294), interceptação do code (CWE-345), confusão de audiência (CWE-287), roubo de *bearer token* (CWE-613), *open redirect* em redirect URIs (CWE-601) e força bruta (CWE-307) — relacionados no modelo de ameaças da Seção 6.1.

## 3. Ambiente

### 3.1 Arquitetura

```mermaid
flowchart LR
  subgraph TB0["Máquina da equipe"]
    NAV["Navegador<br/>(só a tela de login)"]
    CURL["Terminal: curl + oidc_lab.py<br/>papel de cliente-teste e de api-notas"]
  end
  subgraph TB1["Rede Docker m3-federacao"]
    BRK["kc-portal (broker)<br/>broker.localhost:8080<br/>realm portal<br/>clientes: cliente-teste, api-notas<br/>papéis: usuario, gestor"]
    subgraph TB2["Domínio da Universidade"]
      IDP["idp-univali (IdP de origem)<br/>idp.localhost:8081<br/>realm univali<br/>cliente: portal-broker<br/>atributos matricula, vinculo"]
    end
  end
  CURL -- "1. URL de autorização (PKCE)" --> NAV
  NAV -- "2. /auth" --> BRK
  NAV -- "3–4. login no IdP (senha)" --> IDP
  IDP -- "5. code" --> NAV
  BRK -- "6. code → tokens (back-channel)" --> IDP
  BRK -- "8. redirect com code (localhost:9999)" --> NAV
  CURL -- "9–10. /token, /userinfo, /introspect, /logout" --> BRK
```

*Figura 1 – Arquitetura do laboratório e fronteiras de confiança (adaptada do roteiro).*

### 3.2 Versões e digests

| Componente | Versão / digest |
|---|---|
| Keycloak (idp-univali e kc-portal) | `quay.io/keycloak/keycloak:26.8.2` — `sha256:7e66a96e4739239070aeaf72e4c5decf0f7f682cfc725b9f7ea2b336eaba38b3` |
| Docker / Compose | Docker 29.x (Docker Desktop, Windows 10) / Compose 5.7.1 |
| curl / bash | curl 8 do Git Bash |
| Python | 3.13 (ferramentas sem dependências externas) |

O `docker-compose.yml` é o do kit, sem alterações (ambos os Keycloaks em `start-dev`, banco H2 em volume nomeado).

### 3.3 Decisões de configuração

- **Configuração reprodutível.** Além dos passos de tela, a equipe escreveu `ferramentas/configurar_parte_a.py`, que aplica exatamente os passos A1–A6 pela Admin REST API. Ele permite recriar o ambiente do zero (`docker compose down -v`) em segundos para ensaiar a apresentação. Não é configuração de terceiros: foi escrito pela equipe a partir do roteiro.
- **Resolução de `*.localhost` no Python para Windows.** Navegador e curl resolvem `*.localhost` sozinhos; o Python no Windows não (`getaddrinfo failed`). Em vez de editar o arquivo hosts, as ferramentas da equipe resolvem `*.localhost` para 127.0.0.1 internamente, mantendo o cabeçalho `Host` correto.
- **Verificação automatizada do login.** `ferramentas/navegador_simulado.py` percorre o login federado como um navegador (cookies e redirecionamentos) e registra cada requisição. Foi usado para validar os fluxos e montar a tabela da Seção 5.2. Os prints oficiais e a demonstração usam o navegador real com DevTools. Detalhe encontrado: o Keycloak emite cookies `Secure` mesmo em HTTP; navegadores os aceitam em `*.localhost` (origem "potencialmente confiável"), e o simulador reproduz esse comportamento.
- **Segredos fora do Git.** Os segredos ficam em `.segredos.env` (no `.gitignore`); `comandos_equipe.sh` usa marcadores. Neste relatório, segredos e tokens aparecem com no máximo 4 caracteres.
- **Eventos.** Eventos de usuário e de administração foram habilitados nos dois realms (rastreabilidade, Seção 6).

## 4. Parte A – Construção da federação

### A1. Realm e usuários no IdP de origem

Realm `univali` (Display name "Universidade (IdP de origem)"), com *Unmanaged attributes* = Enabled e os usuários abaixo (e-mail verificado, senha não temporária):

| Usuário | Nome | E-mail | matricula | vinculo |
|---|---|---|---|---|
| ana | Ana Aluna | ana@univali.lab | 2026001 | discente |
| bruno | Bruno Bolsista | bruno@univali.lab | 2026002 | discente |
| carla | Carla Docente | carla@univali.lab | 9000001 | docente |

![Print A1-a – Realm univali: Unmanaged Attributes = Enabled.](img/a1-realm-unmanaged.png)
*Print A1-a – Realm univali: Unmanaged Attributes = Enabled.*

![Print A1-b – Usuária ana: atributos matricula e vinculo.](img/a1-ana-atributos.png)
*Print A1-b – Usuária ana: atributos matricula e vinculo.*

### A2. Cliente `portal-broker` no IdP de origem

| Configuração | Valor | Justificativa |
|---|---|---|
| Client authentication | On (confidencial) | o broker é um servidor e guarda segredo |
| Fluxos | só Standard flow | o broker nunca deve receber senha (sem ROPC) |
| Valid redirect URIs | `http://broker.localhost:8080/realms/portal/broker/univali/endpoint` (exata) | evita entrega do code a terceiros |
| PKCE | S256 | protege o code entre IdP e broker |
| Mappers dedicados | `matricula`, `vinculo` (ID, access, userinfo) | claims necessários ao portal |

Segredo do cliente: `Lm40****` (mascarado).

![Print A2-a – Cliente portal-broker: confidencial, só Standard flow, PKCE S256.](img/a2-portal-broker-capability.png)
*Print A2-a – Cliente portal-broker: confidencial, só Standard flow, PKCE S256.*

![Print A2-c – portal-broker: Valid redirect URI exata do broker.](img/a2-portal-broker-redirect.png)
*Print A2-c – portal-broker: Valid redirect URI exata do broker.*

![Print A2-b – portal-broker-dedicated: mappers matricula e vinculo.](img/a2-portal-broker-mappers.png)
*Print A2-b – portal-broker-dedicated: mappers matricula e vinculo.*

**Justificativa LGPD dos claims federados (art. 6º, I a III).**

| Claim | Sai do IdP? | Finalidade / justificativa |
|---|---|---|
| `sub` / `preferred_username` | sim | identificar a pessoa de modo estável e vincular a conta local; indispensável |
| `matricula` | sim | chave acadêmica que o Portal usa para localizar notas/vínculos; necessária à finalidade |
| `vinculo` | sim | base da decisão de autorização (docente → gestor); necessário ao RBAC |
| `name`, `given_name`, `family_name` | sim (escopo `profile`) | exibição na interface; aceitável, mas poderia ser omitido em uma API puramente de dados |
| `email` | sim (escopo `email`) | contato e detecção de conta existente; discutível — o portal poderia funcionar só com a matrícula |
| CPF, data de nascimento, endereço, telefone, curso, notas, foto | **não** | sem relação com a autenticação no portal; compartilhá-los violaria o princípio da necessidade |

Recomendação: em produção, criar um *client scope* específico do parceiro contendo apenas `matricula` e `vinculo`, e remover `email`/`profile` do pedido do broker se não forem usados — minimização tanto no IdP (o que sai) quanto no broker (o que é importado e repassado; note que o broker repassa `matricula` ao `cliente-teste`, mas não `vinculo`).

### A3. Realm `portal`, papéis e papel padrão no broker

Realm `portal` ("Portal Parceiro (broker)"), *Unmanaged attributes* = Enabled, papéis de realm `usuario` e `gestor`, e `usuario` incluído em `default-roles-portal`, para que toda conta federada o receba.

![Print A3-a – Realm portal: papéis usuario e gestor.](img/a3-realm-roles.png)
*Print A3-a – Realm portal: papéis usuario e gestor.*

![Print A3-b – Default roles do realm portal incluindo usuario.](img/a3-default-roles.png)
*Print A3-b – Default roles do realm portal incluindo usuario.*

### A4. Identity provider `univali`

| Configuração | Valor |
|---|---|
| Tipo / alias / display name | OpenID Connect v1.0 / `univali` / "Entrar com a Universidade" |
| Discovery | `http://idp.localhost:8081/realms/univali/.well-known/openid-configuration` → issuer `http://idp.localhost:8081/realms/univali` |
| Autenticação do cliente | Client secret sent in the request body; client ID `portal-broker` |
| PKCE | On, S256 |
| Validate signatures / Use JWKS URL | On / On |
| Scopes | `openid profile email` |
| Trust Email | Off |
| Sync mode | Force |

![Print A4-a – Identity provider univali: alias, display name e redirect URI.](img/a4-idp-geral.png)
*Print A4-a – Identity provider univali: alias, display name e redirect URI.*

![Print A4-b – Endpoints do IdP, Validate signatures/JWKS, PKCE S256, client portal-broker.](img/a4-idp-oidc.png)
*Print A4-b – Endpoints do IdP, Validate signatures/JWKS, PKCE S256, client portal-broker.*

![Print A4-c – Trust Email = Off.](img/a4-idp-trust-email.png)
*Print A4-c – Trust Email = Off.*

![Print A4-d – First broker login e Sync mode = Force.](img/a4-idp-sync-mode.png)
*Print A4-d – First broker login e Sync mode = Force.*

### A5. Mappers do provedor

| Nome | Tipo | Configuração | Efeito |
|---|---|---|---|
| importa-matricula | Attribute Importer | claim `matricula` → atributo `matricula` | copia a matrícula para a conta do broker |
| importa-vinculo | Attribute Importer | claim `vinculo` → atributo `vinculo` | copia o vínculo |
| docente-vira-gestor | Claim to Role | claim `vinculo` = `docente` → papel `gestor` | RBAC federado |

![Print A5 – Mappers do provedor univali.](img/a5-mappers.png)
*Print A5 – Mappers do provedor univali.*

### A6. Clientes de teste no broker

- **cliente-teste**: confidencial; Standard flow + OAuth 2.0 Device Authorization Grant; sem Direct access grants; redirect URI `http://localhost:9999/callback`; PKCE S256. Mappers dedicados: `matricula` (User Attribute, incluindo introspecção), `audiencia-api-notas` (Audience → `api-notas`, no access token) e `origem-da-credencial` (User Session Note `identity_provider` → claim `identity_provider`). Segredo: `mNcV****`.
- **api-notas**: confidencial, nenhum fluxo habilitado; existe apenas para se autenticar no endpoint de introspecção. Segredo: `zmmm****`.

![Print A6-a – cliente-teste: Standard flow + Device Authorization Grant, sem Direct access grants, PKCE S256.](img/a6-cliente-teste-capability.png)
*Print A6-a – cliente-teste: Standard flow + Device Authorization Grant, sem Direct access grants, PKCE S256.*

![Print A6-b – Client scopes do cliente-teste.](img/a6-cliente-teste-scopes.png)
*Print A6-b – Client scopes do cliente-teste.*

![Print A6-c – Mappers dedicados do cliente-teste.](img/a6-cliente-teste-mappers.png)
*Print A6-c – Mappers dedicados do cliente-teste.*

![Print A6-d – api-notas: confidencial, nenhum fluxo habilitado.](img/a6-api-notas-capability.png)
*Print A6-d – api-notas: confidencial, nenhum fluxo habilitado.*

> Os segredos reais estão em `.segredos.env`, fora do Git. Os quatro caracteres acima devem ser conferidos com o ambiente da equipe no dia da entrega, pois mudam a cada recriação do ambiente.

### Critério de conclusão da Parte A — atendido

Contas criadas no broker pelo *first broker login* (consulta à Admin API):

```text
ana:   emailVerified=False atributos={matricula:[2026001], vinculo:[discente]} links=[(univali, ana)]   credenciais=[] papeis=[default-roles-portal]
bruno: emailVerified=False atributos={matricula:[2026002], vinculo:[discente]} links=[(univali, bruno)] credenciais=[] papeis=[default-roles-portal]
carla: emailVerified=False atributos={matricula:[9000001], vinculo:[docente]}  links=[(univali, carla)] credenciais=[] papeis=[default-roles-portal, gestor]
```

`credenciais=[]`: **nenhuma senha existe no broker**. Os atributos vieram dos mappers; `gestor` só para a carla. No token (Seção 5.2), `matricula` e `identity_provider: "univali"` estão presentes.

## 5. Parte B – Fluxos com curl

Variáveis do bloco 0 (`comandos_equipe.sh`): `BROKER=http://broker.localhost:8080/realms/portal/protocol/openid-connect`, `CLIENTE=cliente-teste`, `API=api-notas`, `REDIRECT=http://localhost:9999/callback`, `LAB="python ferramentas/oidc_lab.py"`, segredos carregados de `.segredos.env`.

### 5.1 B1 – Descoberta e chaves públicas

| Item | Broker (`portal`) | IdP (`univali`) |
|---|---|---|
| issuer | `http://broker.localhost:8080/realms/portal` | `http://idp.localhost:8081/realms/univali` |
| authorization / token | `…/portal/protocol/openid-connect/auth` / `…/token` | `…/univali/protocol/openid-connect/auth` / `…/token` |
| userinfo / introspection | `…/userinfo` / `…/token/introspect` | idem no realm univali |
| device / logout / revoke | `…/auth/device` / `…/logout` / `…/revoke` | idem |
| grant types | authorization_code, client_credentials, implicit, password, refresh_token, device_code, jwt-bearer, token-exchange, uma-ticket, ciba | idem |
| algoritmos de assinatura | RS256/384/512, PS256/384/512, ES256/384/512, EdDSA, HS256/384/512 | idem |
| PKCE | plain, S256 | plain, S256 |
| kid de assinatura (RS256, `use=sig`) | `A4vWOwDcMkX2qPytqQPcAuDIqIf-vmrEd4BFRPuj0zg` | `85yVRcl5sZixTTXzHurk0ABExa5F96kLsvnH2LpGDKI` |
| kid de cifragem (RSA-OAEP, `use=enc`) | `2CusDBcw8Sbx5LBeHAkZeWprtplHL62FH6fNRVTMS40` | `WQfhCgFqTAT1m542ExUSddUiKsM-VmBFnjtUOpxGXQw` |

Observação: o documento de descoberta anuncia todos os *grant types* que o servidor suporta; o que um cliente pode efetivamente usar é decidido na configuração dele (o `cliente-teste` não pode usar `password`, por exemplo). Também se anuncia `plain` para PKCE, mas os clientes foram fixados em S256.

### 5.2 B2 – Authorization Code + PKCE

```bash
eval "$($LAB pkce)"     # VERIFIER (segredo, fica no terminal) e CHALLENGE = BASE64URL(SHA256(VERIFIER))
echo "$BROKER/auth?client_id=$CLIENTE&response_type=code&scope=openid%20profile%20email&redirect_uri=$REDIRECT&state=xyz123&code_challenge=$CHALLENGE&code_challenge_method=S256"
CODE='780e…'            # copiado da barra de endereço (localhost:9999/callback?...&code=...)
curl -s -u "$CLIENTE:$SEGREDO" -d grant_type=authorization_code -d "code=$CODE" \
     -d "redirect_uri=$REDIRECT" -d "code_verifier=$VERIFIER" $BROKER/token > tokens.json
```

Resposta (mascarada): `{"access_token":"eyJh****","expires_in":300,"refresh_expires_in":1800,"refresh_token":"eyJh****","token_type":"Bearer","id_token":"eyJh****","scope":"openid profile email", …}`

**Requisições do navegador (primeiro login da ana; valores longos truncados):**

| # | Requisição | Status | Significado (passo da Seção 3.1 do roteiro) |
|---|---|---|---|
| 1 | GET `broker…/portal/protocol/openid-connect/auth?client_id=cliente-teste&…&state=xyz123&code_challenge=_5_3…&code_challenge_method=S256` | 200 | tela de login do broker com "Entrar com a Universidade" (passo 2) |
| 2 | GET `broker…/portal/broker/univali/login?client_id=cliente-teste&tab_id=…&session_code=…` | 303 | broker inicia a **segunda** autorização OIDC, como `portal-broker` (passo 3) |
| 3 | GET `idp…/univali/protocol/openid-connect/auth?client_id=portal-broker&redirect_uri=…/broker/univali/endpoint&state=LPXy…&code_challenge=KH2j…&code_challenge_method=S256&nonce=Xy-x…` | 200 | tela de login do IdP; note o PKCE **próprio** do broker e o `nonce` |
| 4 | POST `idp…/univali/login-actions/authenticate?…` (username, password) | 302 | prova da identidade no IdP (passo 4); `Location: …/broker/univali/endpoint?state=LPXy…&iss=…univali&code=68c4…` (passo 5) |
| 5 | GET `broker…/broker/univali/endpoint?state=…&code=68c4…` | 302 | broker troca esse code por tokens do IdP no back-channel, valida a assinatura e aplica os mappers (passo 6) |
| 6 | GET `broker…/login-actions/first-broker-login?…` | 302 | *first broker login*: cria a conta local (passo 7) |
| 7 | GET `broker…/broker/after-first-broker-login?…` | 302 | `Location: http://localhost:9999/callback?state=xyz123&session_state=…&iss=…portal&code=780e…` (passo 8) |

![Print B2-a – Login federado da ana: DevTools › Network (Preserve log) e o code na barra de endereço.](img/b2-network-ana.png)
*Print B2-a – Login federado da ana: DevTools › Network (Preserve log) e o code na barra de endereço.*

![Print B2-b – Mesmo fluxo para a carla.](img/b2-network-carla.png)
*Print B2-b – Mesmo fluxo para a carla.*

```mermaid
sequenceDiagram
  autonumber
  participant T as Terminal (curl / oidc_lab)
  participant N as Navegador
  participant B as Broker (realm portal)
  participant I as IdP (realm univali)
  T->>T: pkce: VERIFIER, CHALLENGE=S256(VERIFIER)
  T->>N: URL /auth (client_id, redirect_uri, state, code_challenge)
  N->>B: GET /auth
  B-->>N: tela "Entrar com a Universidade"
  N->>B: GET /broker/univali/login
  B-->>N: 303 → IdP /auth (portal-broker, state', nonce, challenge')
  N->>I: GET /auth
  I-->>N: formulário de login
  N->>I: POST credenciais (senha)
  I-->>N: 302 → /broker/univali/endpoint?code'&state'
  N->>B: GET /broker/univali/endpoint?code'
  B->>I: POST /token (code', verifier', segredo portal-broker)
  I-->>B: ID token + access token do IdP (assinados pelo univali)
  B->>B: valida assinatura (JWKS do IdP), mappers, first broker login
  B-->>N: 302 → localhost:9999/callback?code&state=xyz123
  N-->>T: code copiado da barra de endereço
  T->>B: POST /token (code, VERIFIER, segredo cliente-teste)
  B-->>T: access, ID e refresh token (assinados pelo portal)
  T->>B: GET /userinfo (Bearer)
  T->>B: POST /token/introspect (credenciais api-notas)
```

*Figura 2 – Diagrama de sequência do login federado com PKCE.*

**Tokens decodificados (ana).** Access token — cabeçalho `{"alg":"RS256","typ":"JWT","kid":"A4vWOwDc…"}`:

```json
{
  "iss": "http://broker.localhost:8080/realms/portal",
  "aud": ["api-notas", "account"],
  "azp": "cliente-teste",
  "typ": "Bearer",
  "sub": "e3c94aec-8994-4265-832c-31f6dc261513",
  "preferred_username": "ana",
  "email": "ana@univali.lab",
  "email_verified": false,
  "matricula": "2026001",
  "identity_provider": "univali",
  "realm_access": {"roles": ["offline_access", "default-roles-portal", "usuario", "uma_authorization"]},
  "acr": "1",
  "scope": "openid profile email",
  "iat": 1795552013, "exp": 1795552313
}
```

ID token: mesmo `iss`, `sub` e `kid`, mas `"typ":"ID"`, `"aud":"cliente-teste"` e sem `realm_access`. Refresh token: `"alg":"HS512"` (chave simétrica interna do realm, pois só o próprio broker o lê), `"typ":"Refresh"`, `"aud"` = o próprio realm, `exp` 30 min após `iat`.

Carla: `"realm_access":{"roles":[…,"usuario","gestor",…]}`, `"matricula":"9000001"`. Bruno: igual à ana, sem `gestor`.

![Print B2-c – Access token da ana decodificado (aud api-notas, sem gestor).](img/b2b-ana-access.png)
*Print B2-c – Access token da ana decodificado (aud api-notas, sem gestor).*

![Print B2-d – ID token da ana (typ ID, aud cliente-teste).](img/b2b-ana-id.png)
*Print B2-d – ID token da ana (typ ID, aud cliente-teste).*

![Print B2-e – Access token do bruno (discente, sem gestor).](img/b2b-bruno-access.png)
*Print B2-e – Access token do bruno (discente, sem gestor).*

![Print B2-f – ID token do bruno.](img/b2b-bruno-id.png)
*Print B2-f – ID token do bruno.*

![Print B2-g – Access token da carla: papel gestor em realm_access.roles.](img/b2b-carla-access.png)
*Print B2-g – Access token da carla: papel gestor em realm_access.roles.*

![Print B2-h – ID token da carla.](img/b2b-carla-id.png)
*Print B2-h – ID token da carla.*

![Print B2-i – Conta da carla no broker vinculada ao provedor univali.](img/b2b-carla-idp-links.png)
*Print B2-i – Conta da carla no broker vinculada ao provedor univali.*

### 5.3 B3 – Device Authorization Grant (RFC 8628)

```text
$ curl -s -u "$CLIENTE:$SEGREDO" -d scope=openid -d "code_challenge=$CHALLENGE" -d code_challenge_method=S256 $BROKER/auth/device
{"device_code":"VWC1****","user_code":"QKBF-KKWU","verification_uri":"http://broker.localhost:8080/realms/portal/device",
 "verification_uri_complete":"http://broker.localhost:8080/realms/portal/device?user_code=QKBF-KKWU","expires_in":600,"interval":5}

$ curl ... -d grant_type=urn:ietf:params:oauth:grant-type:device_code -d "device_code=$DEVICE_CODE" -d "code_verifier=$VERIFIER" $BROKER/token
{"error":"authorization_pending","error_description":"The authorization request is still pending"}
```

No navegador, `verification_uri_complete` levou ao login do broker → "Entrar com a Universidade" → login no IdP como bruno → tela de consentimento "Grant Access to cliente-teste" (Yes) → "Device Login Successful". A nova consulta devolveu os tokens (`access_token` com `preferred_username: bruno`, `identity_provider: univali`).

Comportamentos observados que confirmam a RFC: uma consulta feita antes do `interval` de 5 s recebeu `{"error":"slow_down"}` (§3.5); e uma consulta sem `code_verifier` foi recusada com `PKCE code verifier not specified` — o Keycloak também exige o PKCE neste fluxo.

**Uso real e risco.** O fluxo atende dispositivos sem navegador ou com teclado limitado: smart TVs, consoles, CLIs (`gh auth login`, `az login --use-device-code`), IoT. O risco é o *device code phishing*: o atacante inicia o fluxo no próprio dispositivo e convence a vítima a digitar o `user_code` em uma página legítima ("confirme seu acesso com o código XYZ"); a vítima autentica com credenciais e MFA verdadeiros, e os tokens vão para o dispositivo do atacante. Mitigações: tela de consentimento clara mostrando o cliente, códigos de vida curta (aqui 600 s), restringir o fluxo a clientes que realmente precisam dele e monitorar eventos `OAUTH2_DEVICE_VERIFY_USER_CODE`.

![Print B3-a – Tela de consentimento do Device Flow.](img/b3-consentimento.png)
*Print B3-a – Tela de consentimento do Device Flow.*

![Print B3-b – Device Login Successful.](img/b3-sucesso.png)
*Print B3-b – Device Login Successful.*

### 5.4 B4 – Usar, consultar e renovar o token

```text
$ curl -s -H "Authorization: Bearer $AT" $BROKER/userinfo
{"sub":"e3c94aec-…","identity_provider":"univali","email_verified":false,"matricula":"2026001","name":"Ana Aluna",
 "preferred_username":"ana","given_name":"Ana","family_name":"Aluna","email":"ana@univali.lab"}

$ curl -s -u "$API:$SEGREDO_API" -d "token=$AT" $BROKER/token/introspect
{"active":true,"username":"ana","aud":["api-notas","account"],"client_id":"cliente-teste","matricula":"2026001",
 "identity_provider":"univali","realm_access":{"roles":["offline_access","default-roles-portal","usuario","uma_authorization"]},"token_type":"Bearer",…}

$ curl -s -u "$CLIENTE:$SEGREDO" -d grant_type=refresh_token -d "refresh_token=$RT" $BROKER/token
{"access_token":"eyJh****","expires_in":300,"refresh_expires_in":1800,"refresh_token":"eyJh****","id_token":"eyJh****",…}
```

![Print B4 – Respostas de userinfo, introspecção e refresh no terminal.](img/b4-respostas.png)
*Print B4 – Respostas de userinfo, introspecção e refresh no terminal.*

### 5.5 B5 – Respostas às perguntas obrigatórias

**B-Q1 – ID token, access token e refresh token.** O **ID token** é para o *cliente*: prova a autenticação (quem, quando, por qual IdP; `aud` = `cliente-teste`, `typ` = `ID`) e não deve ser enviado a APIs. O **access token** é para o *servidor de recursos*: representa a autorização concedida (papéis, escopos, `aud` = `api-notas`), tem vida curta (300 s) e é apresentado como *bearer*. O **refresh token** é para o *servidor de autorização*: só o broker o lê (assinado em HS512 com chave interna, `aud` = o próprio realm), serve para obter novos access tokens sem novo login e deve ficar guardado no cliente. A API deve aceitar **apenas o access token**, e só se `aud` a incluir: o ID token tem `aud` = cliente e nenhuma informação de autorização; o refresh token, se exposto, permitiria cunhar novos tokens.

**B-Q2 – state, nonce e PKCE.** `state` é um valor aleatório que o cliente envia em `/auth` e confere no retorno; impede **CSRF no retorno** (o atacante não consegue fazer a vítima "logar" com um code dele). No B2, `state=xyz123` voltou idêntico no callback; o broker usou o seu próprio `state` (`LPXy…`) na perna com o IdP. `nonce` vai no pedido e volta **dentro do ID token**; o cliente rejeita ID tokens cujo `nonce` não seja o da sua sessão, o que impede **replay do ID token**. O broker enviou `nonce=Xy-x…` ao IdP. **PKCE** liga o code a quem iniciou o fluxo: impede o uso de um **code interceptado**, pois o atacante não tem o `code_verifier`.

**B-Q3 – Quem assina o token recebido pelo curl.** O **broker**. O access token e o ID token têm `iss = http://broker.localhost:8080/realms/portal` e `kid = A4vWOwDc…`, que é a chave RS256 publicada em `/realms/portal/…/certs`; a chave do IdP (`85yVRcl5…`) não aparece. O token do IdP chega apenas ao broker, no back-channel (passo 6), e é validado contra o JWKS do IdP (`Validate signatures` + `Use JWKS URL`). **Reemitir a identidade** significa que o broker consome a asserção do IdP, cria/atualiza uma conta local (outro `sub`), aplica as próprias regras (papéis, tempos de sessão, mappers) e assina um token novo. Consequências: os clientes do parceiro confiam em um único emissor e não precisam conhecer o IdP; o broker passa a ser responsável pelo que afirma, inclusive pelo que deixa de repassar (como o nível de autenticação, `acr: "1"`).

**B-Q4 – Como `vinculo=docente` vira `gestor`.** (1) No IdP, o usuário tem o atributo `vinculo=docente`; (2) o mapper **User Attribute `vinculo`** do cliente `portal-broker` (escopo dedicado) coloca o claim `vinculo` no ID token/userinfo emitidos para o broker; (3) no broker, o mapper de provedor **`docente-vira-gestor` (Claim to Role)** compara o claim com o valor `docente` e atribui o papel de realm `gestor` (com Sync mode Force, isso é reavaliado a cada login); (4) `importa-vinculo` também grava o atributo na conta local; (5) o *client scope* padrão `roles` do broker coloca os papéis em `realm_access.roles` do access token. A decisão de autorização é do **broker (parceiro)**: o IdP só atesta um atributo; quem decide que "docente" significa "gestor" no Portal é a regra configurada pelo parceiro, que responde por ela. Por isso ana e bruno (discentes) não recebem `gestor`.

**B-Q5 – Por que `email_verified` é `false` no broker.** No IdP, o e-mail foi marcado como verificado. O broker, porém, foi configurado com **Trust Email = Off**: ele não importa a verificação feita por outro domínio e cria a conta local com `emailVerified=false` (confirmado na Admin API). Isso é deliberado: se o broker confiasse no e-mail de qualquer IdP, um provedor malicioso ou mal configurado poderia afirmar `email_verified=true` para o e-mail de outra pessoa e, com vinculação automática por e-mail, assumir a conta dela (tomada de conta). Trust Email = On só é aceitável para IdPs que de fato verificam e-mails e são confiáveis.

**B-Q6 – Tempos de vida (realm `portal`).**

| Item | Valor | Onde configurar |
|---|---|---|
| Authorization code | 60 s (Client login timeout) | Realm settings > Sessions/Tokens |
| Access token | 300 s | Realm settings > Tokens > Access Token Lifespan |
| Refresh token | segue a sessão: `refresh_expires_in` = 1800 s (SSO Session Idle) | Realm settings > Sessions |
| Sessão SSO | ociosa 30 min, máxima 10 h | Realm settings > Sessions |
| Device code | 600 s, intervalo de consulta 5 s | Realm settings > Tokens (OAuth 2.0 Device) |
| Rotação de refresh token | desativada (Revoke Refresh Token = Off) | Realm settings > Tokens |

Os valores também podem ser sobrescritos por cliente (Clients > Advanced > Advanced settings).

**B-Q7 – Validação local × introspecção.** A **validação local** (verificar assinatura com o JWKS em cache, `alg` esperado, `iss`, `aud`, `exp`) é rápida, escala e funciona mesmo se o broker estiver indisponível, mas não enxerga revogação: um token de uma sessão encerrada continua aceito até expirar. A **introspecção** consulta o estado atual da sessão (logout, revogação, reuso de code), mas adiciona latência e uma dependência síncrona do servidor de autorização, que vira ponto único de falha e de carga (mitigável com cache curto). Um meio-termo comum: validação local com tokens de vida curta e introspecção apenas em operações sensíveis. O cliente que faz a introspecção **precisa se autenticar** porque a resposta revela dados pessoais e de autorização (usuário, matrícula, papéis); sem autenticação, o endpoint seria um oráculo para quem tivesse um token roubado ou quisesse testar tokens. Além disso, a autenticação permite ao Keycloak aplicar a **regra de audiência**: só responde `active:true` a quem está no `aud`.

## 6. Conceitos da disciplina no laboratório

| Conceito (unidade) | Onde apareceu no laboratório |
|---|---|
| Identificação, autenticação, autorização e federação (U4) | `preferred_username`/`sub` identificam; a senha é verificada **somente** no IdP (o broker tem `credenciais=[]`); os papéis `usuario`/`gestor` são atribuídos pelo broker; a cadeia de confiança é IdP → broker (cliente `portal-broker` + JWKS) → clientes (`cliente-teste`, `api-notas`). |
| Autenticidade e integridade (U1) | Assinatura RS256 com `kid` publicado no JWKS e `iss` do broker; o broker valida a assinatura do IdP pelo JWKS (A4). |
| Confidencialidade e LGPD (U1) | Seleção justificada de claims no A2/A5 (Seção 4); tela de consentimento do B3, onde o usuário vê o que o cliente recebe. |
| Não repúdio e rastreabilidade (U1) | Eventos de usuário e de administração habilitados nos dois realms. O registro do broker mostra os logins federados (`LOGIN`), a troca do code (`CODE_TO_TOKEN`) e o Device Flow (`OAUTH2_DEVICE_VERIFY_USER_CODE`, `OAUTH2_DEVICE_CODE_TO_TOKEN`), com horário, usuário, IP e cliente (Print 6-a). Para registrar o reuso de code e a revogação, o mesmo code foi trocado duas vezes (a segunda foi recusada com `invalid_grant` / `Code not valid`, evento `CODE_TO_TOKEN_ERROR`) e a sessão foi encerrada pelo back-channel (`/logout` → 204, evento `LOGOUT`; a introspecção do mesmo token passou de `active: True` para `active: False`) (Prints 6-b e 6-c). Limite: sem relógio confiável e sem logs imutáveis, isso é rastreabilidade, não não-repúdio forte. |
| Disponibilidade (U1) | Broker e IdP em instância única: a queda de qualquer um interrompe o login federado. A detecção de força bruta ativa no IdP também pode ser usada para bloquear contas legítimas (T7); por isso o bloqueio é temporário. |
| OWASP Top 10:2025 (U1/U2) | A07 (força bruta, roubo e reuso de token, confusão de audiência); A01 (redirect URI com curinga); A02 (Trust Email, curingas, mappers); A04 (HTTP sem TLS). |
| STRIDE (U2) | Modelo a seguir. |
| Controles lógicos e criptográficos (U3) | PKCE, validação de JWT, introspecção, regra de audiência, detecção de força bruta. O laboratório usa HTTP: em produção, TLS em todas as pernas é obrigatório (tokens, codes e segredos trafegam em claro aqui), além de `KC_HOSTNAME` https, cookies `Secure` reais e HSTS. |
| MFA, RBAC, OAuth/OIDC, JWT, Keycloak (U4) | Partes A e B: RBAC federado (docente → `gestor`), fluxos OIDC e JWT. MFA não foi implementado; os tokens do broker trazem `"acr": "1"`. |

![Print 6-a – Events › User events do realm portal.](img/eventos-broker.png)
*Print 6-a – Events › User events do realm portal.*

![Print 6-b – Reuso do mesmo code recusado e revogação da sessão pelo logout.](img/eventos-reuso-revogacao-terminal.png)
*Print 6-b – Reuso do mesmo code recusado e revogação da sessão pelo logout.*

![Print 6-c – Eventos CODE_TO_TOKEN_ERROR (reuso de code) e LOGOUT (revogação) no realm portal.](img/eventos-reuso-revogacao.png)
*Print 6-c – Eventos CODE_TO_TOKEN_ERROR (reuso de code) e LOGOUT (revogação) no realm portal.*

### 6.1 Modelo de ameaças do fluxo federado (STRIDE)

```mermaid
flowchart LR
  U(["Usuário"])
  subgraph TB0["Fronteira: dispositivo do usuário"]
    NAV["Navegador"]
    CLI["Cliente (curl / cliente-teste)"]
  end
  subgraph TB1["Fronteira: parceiro"]
    BRK["Broker (portal)"]
    API["API (api-notas)"]
    DSB[("Contas e sessões do broker")]
  end
  subgraph TB2["Fronteira: Universidade"]
    IDP["IdP (univali)"]
    DSI[("Usuários, senhas, OTP")]
  end
  U -->|credenciais| NAV
  NAV -->|/auth, redirect com code| BRK
  NAV -->|login senha| IDP
  BRK -->|code→tokens, JWKS| IDP
  CLI -->|code+verifier+segredo| BRK
  CLI -->|Bearer access token| API
  API -->|introspecção| BRK
  BRK --- DSB
  IDP --- DSI
```

*Figura 3 – DFD do login federado com fronteiras de confiança.*

| # | STRIDE | Agente | Ação | Elemento | Fraqueza | Impacto | Situação |
|---|---|---|---|---|---|---|---|
| T1 | **S**poofing | atacante remoto | força bruta / credential stuffing contra o login do IdP | IdP (univali) | CWE-307 | tomada de conta federada em todos os parceiros | **Plausível** – mitigada pela detecção de força bruta do IdP (bloqueio temporário após 5 falhas); MFA não implementado |
| T2 | **S**poofing | app malicioso / atacante na rede | intercepta o code e tenta trocá-lo | fluxo navegador → cliente | CWE-345 | obtenção de tokens da vítima | **Plausível** – mitigada por PKCE S256 e redirect URI exata (A2, A6) |
| T3 | **T**ampering | usuário mal-intencionado | altera `realm_access` no JWT ou usa `alg: none` | access token → API | CWE-347 | elevação a `gestor` | **Plausível** – mitigada pela assinatura RS256 verificada no JWKS |
| T4 | **R**epudiation | usuário / administrador | nega ter feito login federado ou alterado configuração | broker e IdP | CWE-778 (registro insuficiente) | impossibilidade de auditoria | **Plausível** – eventos habilitados, mas sem retenção imutável nem relógio confiável |
| T5 | **I**nformation disclosure | atacante na rede local | captura tokens, codes e segredos em HTTP | todos os fluxos | CWE-319 | roubo de sessão e de dados pessoais (LGPD) | **Plausível** – laboratório sem TLS |
| T6 | **I**nformation disclosure | parceiro / broker | recebe claims além do necessário | claims IdP → broker | CWE-359 | violação do princípio da necessidade (LGPD) | **Plausível** – mitigada pela seleção de claims (A2) |
| T7 | **D**enial of service | atacante remoto | dispara falhas de login para bloquear contas | IdP | CWE-645 | docentes/alunos sem acesso | **Plausível** – efeito colateral de qualquer bloqueio por conta |
| T8 | **E**levation of privilege | IdP alternativo não confiável | afirma `vinculo=docente` ou e-mail verificado de outra pessoa | mappers do broker | CWE-287 / CWE-269 | papel `gestor` indevido; tomada de conta | **Plausível** – mitigada por mappers por provedor e Trust Email Off |
| T9 | **S**poofing / **E** | serviço comprometido | reapresenta token emitido para outro destinatário | API | CWE-287 | acesso indevido à API | **Plausível** – mitigada pela regra de audiência (`aud` = `api-notas`, B4) |
| T10 | **S**poofing | ladrão de token | reutiliza bearer token de outra máquina | API / userinfo | CWE-613 | uso da sessão da vítima | **Plausível** – mitigada por vida curta e introspecção; residual até `exp` |

## 7. Conclusão

**Lições aprendidas.** (1) Em uma federação, a senha só existe em um lugar — o broker não guardou credencial alguma — e a confiança é configurada, não presumida: cliente registrado, redirect URI exata, PKCE, assinatura validada pelo JWKS. (2) O broker reemite a identidade: os clientes só veem o emissor `portal`, o que simplifica a integração, mas transfere ao broker a responsabilidade pelas decisões de autorização (docente → gestor) e pelo que se perde no caminho (`acr`). (3) Decodificar não é validar; a segurança do JWT está na assinatura, no algoritmo fixado e nas verificações de `iss`/`aud`/`exp`. (4) Tokens *bearer* são como dinheiro em espécie: vida curta, introspecção e vinculação ao cliente reduzem o prejuízo do roubo. (5) Cada defesa tem uma configuração que a desfaz (curinga, mapper de audiência, Trust Email) — boa parte do risco real é de configuração (A02).

**Limitações.** Ambiente HTTP, banco H2 embutido em modo `start-dev`, uma única instância de cada servidor, segredos estáticos e usuários de teste; parte das execuções foi automatizada com ferramentas da equipe, reproduzidas no navegador para a demonstração.

**O que mudaria em produção.** TLS em todas as pernas (e `KC_HOSTNAME` https), modo `start` com banco externo (PostgreSQL) e cache distribuído em cluster para alta disponibilidade, segredos em cofre (Vault/KMS) com rotação, clientes autenticados por `private_key_jwt` ou mTLS em vez de segredo compartilhado, rotação de refresh token, DPoP, tempos de vida curtos, MFA no IdP com propagação de `acr`/`amr` até o token do broker, logs de eventos enviados a um SIEM com retenção, e revisão periódica de redirect URIs e mappers.

## Referências

BRASIL. **Lei nº 13.709, de 14 de agosto de 2018**. Lei Geral de Proteção de Dados Pessoais (LGPD). Brasília, DF: Presidência da República, 2018.

DENNISS, W. et al. **RFC 8628**: OAuth 2.0 Device Authorization Grant. IETF, 2019.

FETT, D. et al. **RFC 9449**: OAuth 2.0 Demonstrating Proof of Possession (DPoP). IETF, 2023.

HARDT, D. (ed.). **RFC 6749**: The OAuth 2.0 Authorization Framework. IETF, 2012.

JONES, M.; BRADLEY, J.; SAKIMURA, N. **RFC 7519**: JSON Web Token (JWT). IETF, 2015.

KEYCLOAK. **Server Administration Guide**. Disponível em: https://www.keycloak.org/documentation. Acesso em: 29 nov. 2026.

LODDERSTEDT, T. et al. **RFC 9700**: Best Current Practice for OAuth 2.0 Security. IETF, 2025.

NATIONAL INSTITUTE OF STANDARDS AND TECHNOLOGY (NIST). **SP 800-63-4**: Digital Identity Guidelines. Gaithersburg: NIST, 2025.

OPENID FOUNDATION. **OpenID Connect Core 1.0**. Disponível em: https://openid.net/specs/openid-connect-core-1_0.html. Acesso em: 29 nov. 2026.

OWASP FOUNDATION. **OWASP Top 10:2025**. Disponível em: https://owasp.org/Top10/. Acesso em: 29 nov. 2026.

RICHER, J. (ed.). **RFC 7662**: OAuth 2.0 Token Introspection. IETF, 2015.

SAKIMURA, N.; BRADLEY, J.; AGARWAL, N. **RFC 7636**: Proof Key for Code Exchange by OAuth Public Clients. IETF, 2015.

SHEFFER, Y.; HARDT, D.; JONES, M. **RFC 8725**: JSON Web Token Best Current Practices. IETF, 2020.

## Declaração de uso de ferramentas de IA

A equipe utilizou a IA Claude , via Claude Code para ajudar a montar o docker e montar o relatório

## Apêndice A – Arquivos do repositório (`trabalho3/`)

| Arquivo | Conteúdo |
|---|---|
| `docker-compose.yml` | compose do kit, sem alterações |
| `comandos_equipe.sh` | comandos da equipe, bloco a bloco, com segredos substituídos por marcadores |
| `ferramentas/oidc_lab.py` | ferramenta do kit (PKCE, decodificar, forjar) |
| `ferramentas/configurar_parte_a.py` | aplica A1–A6 pela Admin REST API |
| `ferramentas/navegador_simulado.py` | percorre o login federado e registra as requisições |
| `ferramentas/admin_consulta.py` | consultas de evidência pela Admin API |
| `realms/realm-*.json` | *partial export* dos realms (segredos mascarados pelo Keycloak) |
| `relatorio/` | este relatório (Markdown) e o gerador de PDF |
