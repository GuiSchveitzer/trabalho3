. ./.segredos.env
BROKER=http://broker.localhost:8080/realms/portal/protocol/openid-connect; IDP=http://idp.localhost:8081/realms/univali/protocol/openid-connect
CLIENTE=cliente-teste; API=api-notas; REDIRECT=http://localhost:9999/callback; LAB="python ferramentas/oidc_lab.py"; NAV="python ferramentas/navegador_simulado.py"
m() { python -c "import sys,json;d=json.load(sys.stdin);print(json.dumps({k:(v[:4]+'****' if isinstance(v,str) and len(v)>40 else v) for k,v in d.items()},ensure_ascii=False))"; }
obter_code() { eval "$($LAB pkce)"; local r=${3:-$REDIRECT}
  URL="$BROKER/auth?client_id=$CLIENTE&response_type=code&scope=openid%20profile%20email&redirect_uri=$r&state=xyz123&code_challenge=$CHALLENGE&code_challenge_method=S256"
  CB=$($NAV "$URL" "$1" "$2" 2>/dev/null); CODE=$(python -c "import sys,urllib.parse as p;print(p.parse_qs(p.urlparse(sys.argv[1]).query)['code'][0])" "$CB"); }
trocar() { curl -s -u "$CLIENTE:$SEGREDO" -d grant_type=authorization_code -d "code=$1" -d "redirect_uri=$REDIRECT" ${2:+-d "code_verifier=$2"} $BROKER/token; }
obter_token() { obter_code "$1" "$2"; trocar "$CODE" "$VERIFIER" > tokens.json; AT=$($LAB campo access_token < tokens.json); RT=$($LAB campo refresh_token < tokens.json); IDT=$($LAB campo id_token < tokens.json); }
introspect() { curl -s -u "$API:$SEGREDO_API" -d "token=$1" $BROKER/token/introspect | python -c "import sys,json;d=json.load(sys.stdin);print({k:d[k] for k in ('active','username','aud','client_id') if k in d})"; }
