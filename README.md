# Trabalho 3 – Federação de credenciais com Keycloak

```bash
docker compose up -d                          # sobe idp-univali (8081) e kc-portal (8080)
python ferramentas/configurar_parte_a.py      # aplica A1–A6 e grava os segredos em .segredos.env (fora do Git)
# depois siga comandos_equipe.sh bloco a bloco (Git Bash)
python relatorio/gerar_pdf.py                 # gera relatorio/relatorio.pdf
```

Segredos nunca são versionados: `comandos_equipe.sh` usa marcadores e lê os valores reais de `.segredos.env`.
