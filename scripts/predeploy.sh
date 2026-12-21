#!/usr/bin/env bash
# Amigo Mail (webmail.portalamigo.com.br) — pré-deploy único com trava. NÃO faz deploy.
# Uso: scripts/predeploy.sh [--simulate-failure]
# Deploy seguro (depois deste script passar): backup de /opt/amigo-mail-ui na LocaCloud,
#   rsync do Capitão (sem .git/data/node_modules), systemctl restart amigo-mail-ui,
#   prova: curl -fsS https://webmail.portalamigo.com.br/health  ({"ok":true,...})
# Rollback: restaurar o backup de /opt/amigo-mail-ui e reiniciar o serviço.
# Nunca sobrescrever .env inteiro (mesclar); /etc/amigo-mail-ui.env fica fora do Git.
set -euo pipefail
cd "$(dirname "$0")/.."
exec 9>/tmp/predeploy-amigo-mail.lock; flock -n 9 || { echo "ABORTADO: outro pré-deploy do Amigo Mail rodando"; exit 1; }
trap 'echo "PRE-DEPLOY ABORTADO (amigo-mail) na linha $LINENO — deploy NÃO deve seguir"; exit 1' ERR
echo "== amigo-mail pré-deploy $(date -Is) =="
if [ "${1:-}" = "--simulate-failure" ]; then echo "SIMULAÇÃO: falha descartável forçada"; false; fi
if [ -n "$(git status --porcelain)" ] && [ "${PREDEPLOY_ALLOW_DIRTY:-0}" != "1" ]; then
  echo "ABORTADO: árvore git suja — commitar antes do deploy (ou PREDEPLOY_ALLOW_DIRTY=1 consciente)"; git status --short; exit 1; fi
echo "-- sintaxe"; node --check server.js
echo "-- marcador frontend"; grep -qi "Amigo Mail" public/index.html
echo "-- testes"; npm test
echo "-- migrações: nenhuma (sem banco SQL; estado em JSON no DATA_DIR de produção — não tocar)"
echo "PRE-DEPLOY OK (amigo-mail) — liberado para o deploy documentado no topo deste script"
