"""
navegador_simulado.py - percorre o login federado como um navegador faria (cookies + redirecionamentos),
registrando cada requisicao. Serve para a equipe VERIFICAR o fluxo e gerar a tabela de requisicoes;
a demonstracao/print oficial continua sendo feita no navegador real com o DevTools.
Sem dependencias externas. Use SOMENTE contra o ambiente local.

  python navegador_simulado.py "<URL de autorizacao>" <usuario> <senha> [--otp CODIGO]
      imprime no stdout a URL final (http://localhost:9999/callback?...code=...)
      e no stderr o rastro das requisicoes (metodo, URL, status, Location)

  python navegador_simulado.py "<verification_uri_complete>" <usuario> <senha> --device
      faz o login do fluxo de dispositivo e aceita a tela de consentimento
"""
import html
import http.cookiejar
import re
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request

_gai = socket.getaddrinfo
socket.getaddrinfo = lambda h, *a, **k: _gai("127.0.0.1" if str(h).endswith(".localhost") else h, *a, **k)


class SemRedirecionar(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


jar = http.cookiejar.CookieJar()
abridor = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), SemRedirecionar)
passo = 0


def curto(url):
    return re.sub(r"(code|session_code|state|tab_id|execution|client_data)=([^&]{6})[^&]*", r"\1=\2...", url)


def ir(url, dados=None):
    global passo
    passo += 1
    corpo = urllib.parse.urlencode(dados).encode() if dados is not None else None
    try:
        resp = abridor.open(urllib.request.Request(url, corpo))
        status, local, texto = resp.status, None, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        status, local, texto = e.code, e.headers.get("Location"), e.read().decode("utf-8", "replace")
    # Keycloak marca os cookies como Secure; navegadores os aceitam em *.localhost por HTTP
    # ("potentially trustworthy origin"), o cookiejar do Python nao. Reproduz o comportamento do navegador.
    for c in jar:
        if c.domain.endswith("localhost"):
            c.secure = False
    metodo = "POST" if dados is not None else "GET"
    print(f"[{passo:02}] {metodo} {curto(url)} -> {status}" + (f"  Location: {curto(local)}" if local else ""),
          file=sys.stderr)
    return status, (urllib.parse.urljoin(url, local) if local else None), texto


def formulario(texto, base):
    m = re.search(r'<form[^>]*action="([^"]+)"', texto)
    return urllib.parse.urljoin(base, html.unescape(m.group(1))) if m else None


def main():
    if len(sys.argv) < 4:
        sys.exit(__doc__)
    url, usuario, senha = sys.argv[1:4]
    otp = sys.argv[sys.argv.index("--otp") + 1] if "--otp" in sys.argv else None
    device = "--device" in sys.argv
    credencial_enviada = otp_enviado = False

    for _ in range(25):
        status, local, texto = ir(url) if not isinstance(url, tuple) else ir(*url)
        if local:
            # saiu do broker/IdP (callback do cliente, ou endereco do atacante no C6): o code esta aqui
            if urllib.parse.urlparse(local).hostname not in ("broker.localhost", "idp.localhost"):
                print(local)
                return
            url = local
            continue
        atual = url if not isinstance(url, tuple) else url[0]
        # Tela de login do broker: botao "Entrar com a Universidade"
        m = re.search(r'href="([^"]*/broker/univali/login[^"]*)"', texto)
        if m and not credencial_enviada:
            url = urllib.parse.urljoin(atual, html.unescape(m.group(1)))
            continue
        acao = formulario(texto, atual)
        if 'name="password"' in texto and not credencial_enviada:
            url, credencial_enviada = (acao, {"username": usuario, "password": senha, "credentialId": ""}), True
        elif 'name="otp"' in texto and otp and not otp_enviado:
            url, otp_enviado = (acao, {"otp": otp}), True
        elif device and 'name="accept"' in texto:
            url = (acao, {"accept": "Yes"})
        elif device and ("Device Login Successful" in texto or "dispositivo" in texto.lower()
                         and "sucesso" in texto.lower()):
            print("device: login concluido e acesso concedido")
            return
        else:
            erro = re.search(r'(kc-feedback-text|alert-error)[^>]*>([^<]+)', texto)
            titulo = re.search(r"<title>([^<]+)", texto)
            sys.exit(f"parou em {curto(atual)} (HTTP {status}): "
                     f"{(erro.group(2) if erro else titulo.group(1) if titulo else texto[:300]).strip()}")
    sys.exit("redirecionamentos demais")


if __name__ == "__main__":
    main()
