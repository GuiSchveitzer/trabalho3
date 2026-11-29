# =====================================================================
# Trabalho M3 - comandos da equipe (bash / Git Bash). Baseado no comandos_curl.sh do kit.
# NAO execute tudo de uma vez: copie bloco a bloco, conforme o roteiro.
# Os segredos NAO estao aqui: ficam em .segredos.env (gerado por ferramentas/configurar_parte_a.py,
# ou copiados da aba Credentials), que esta no .gitignore.
# =====================================================================

# ---------- 0. Variaveis
BROKER=http://broker.localhost:8080/realms/portal/protocol/openid-connect
IDP=http://idp.localhost:8081/realms/univali/protocol/openid-connect
CLIENTE=cliente-teste
API=api-notas
REDIRECT=http://localhost:9999/callback
LAB="python ferramentas/oidc_lab.py"
NAV="python ferramentas/navegador_simulado.py"   # so para verificacao; a demo usa o navegador
SEGREDO='<SEGREDO_CLIENTE_TESTE>'                 # marcador
SEGREDO_API='<SEGREDO_API_NOTAS>'                 # marcador
[ -f .segredos.env ] && . ./.segredos.env         # sobrescreve os marcadores localmente
mascara() { echo "${1:0:4}****"; }                # para mostrar segredos/tokens no relatorio

# ---------- A. Configuracao (alternativa reprodutivel aos passos de tela A1-A6)
# python ferramentas/configurar_parte_a.py

# ---------- B1. Descoberta e chaves publicas
curl -s http://broker.localhost:8080/realms/portal/.well-known/openid-configuration
curl -s $BROKER/certs
curl -s $IDP/certs

# ---------- B2. Authorization Code + PKCE
eval "$($LAB pkce)"
URL="$BROKER/auth?client_id=$CLIENTE&response_type=code&scope=openid%20profile%20email&redirect_uri=$REDIRECT&state=xyz123&code_challenge=$CHALLENGE&code_challenge_method=S256"
echo "$URL"
# navegador anonimo -> "Entrar com a Universidade" -> login -> copiar code= da barra de endereco
# (verificacao sem navegador:  CALLBACK=$($NAV "$URL" ana 'Senha#Ana2026'); CODE=${CALLBACK##*code=})
CODE='COLE_O_CODE_AQUI'
curl -s -u "$CLIENTE:$SEGREDO" -d grant_type=authorization_code -d "code=$CODE" \
     -d "redirect_uri=$REDIRECT" -d "code_verifier=$VERIFIER" $BROKER/token > tokens.json
AT=$($LAB campo access_token < tokens.json)
RT=$($LAB campo refresh_token < tokens.json)
IDT=$($LAB campo id_token < tokens.json)
$LAB decodificar "$AT"
$LAB decodificar "$IDT"

# ---------- B3. Device Authorization Grant (RFC 8628)
eval "$($LAB pkce)"
curl -s -u "$CLIENTE:$SEGREDO" -d scope=openid -d "code_challenge=$CHALLENGE" \
     -d code_challenge_method=S256 $BROKER/auth/device > device.json
cat device.json
DEVICE_CODE=$($LAB campo device_code < device.json)
curl -s -u "$CLIENTE:$SEGREDO" -d grant_type=urn:ietf:params:oauth:grant-type:device_code \
     -d "device_code=$DEVICE_CODE" -d "code_verifier=$VERIFIER" $BROKER/token   # authorization_pending
# abrir verification_uri_complete, entrar pela Universidade e clicar "Yes" no consentimento; repetir:
curl -s -u "$CLIENTE:$SEGREDO" -d grant_type=urn:ietf:params:oauth:grant-type:device_code \
     -d "device_code=$DEVICE_CODE" -d "code_verifier=$VERIFIER" $BROKER/token

# ---------- B4. Usar, consultar e renovar
curl -s -H "Authorization: Bearer $AT" $BROKER/userinfo
curl -s -u "$API:$SEGREDO_API" -d "token=$AT" $BROKER/token/introspect
curl -s -u "$CLIENTE:$SEGREDO" -d grant_type=refresh_token -d "refresh_token=$RT" $BROKER/token
