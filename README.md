# Trabalho 3 – Federação de credenciais com Keycloak

```bash
docker compose up -d                          # sobe idp-univali (8081) e kc-portal (8080)
# configure A1–A6 no console de administração (http://localhost:8081/admin e :8080/admin)
# copie os segredos dos clientes para .segredos.env e siga comandos_equipe.sh bloco a bloco (Git Bash)
```

O relatório está em `relatorio.pdf`.

Segredos nunca são versionados: `comandos_equipe.sh` usa marcadores e lê os valores reais de `.segredos.env`.
