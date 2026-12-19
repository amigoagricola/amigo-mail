# Amigo Mail (Webmail)

Webmail do Ecossistema Portal Amigo, visual inspirado no Gmail, em `https://webmail.portalamigo.com.br`.

## Arquitetura
- Fonte: servidor Capitão, `/data/apps/amigo-mail` (desenvolver aqui).
- Produção: LocaCloud `164.163.11.236`, `/opt/amigo-mail-ui`, serviço `amigo-mail-ui.service`, porta `127.0.0.1:3010`, atrás do Cloudflare Tunnel.
- Backend Node.js sem build (`server.js` + `public/index.html`), IMAP `127.0.0.1:143` e SMTP `127.0.0.1:587` do container `amigo-mail` (docker-mailserver: Postfix + Dovecot + OpenDKIM).
- Sessão: cookie HttpOnly criptografado (AES-256-GCM) com `SESSION_SECRET` de `/etc/amigo-mail-ui.env` (chmod 600, fora do Git).
- Contatos/configurações por usuário: JSON em `DATA_DIR` (produção `/opt/amigo-mail-ui/data`, chmod 600 por arquivo).

## Funções
- Login IMAP, pastas do sistema e personalizadas (criar pasta), contadores de não lidos. Barra lateral com as caixas de entrada primeiro, da primeira para a última: Caixa de entrada principal, depois as caixas do Gmail na ordem em que foram conectadas, e só então Enviados/Rascunhos/Arquivo/Spam/Lixeira e pastas personalizadas (`sortFolders`).
- Lista paginada, busca (assunto/remetente/corpo), leitura com HTML isolado em iframe sandbox e anexos para download. Botão **Data ↓/↑** no topo da lista alterna a ordem dos e-mails por data: decrescente (mais recentes primeiro, padrão) e crescente (mais antigos primeiro), valendo para a pasta/busca inteira (ordenação no servidor em `listMessages`/`sortMessagesByDate`, parâmetro `sort=asc|desc` em `/api/messages`), com a escolha guardada no navegador (`amigo-mail-sort`).
- Ações: arquivar, spam, lixeira, excluir, lido/não lido, estrela, mover (API), seleção em lote. Ao selecionar um ou mais e-mails (ou selecionar todos), a barra muda para o modo seleção estilo Gmail, com contador e ícones de arquivar/spam/lixeira 🗑 em destaque; dentro da Lixeira, o ícone vira excluir definitivamente, com confirmação.
- Escrever com De/Cc/Cco/anexos, responder, encaminhar, salvar rascunho, cópia em Enviados.
- Contatos: cadastrar, listar, excluir, escrever para contato.
- Configurações: nome de exibição, assinatura, encaminhamento automático (manter ou não cópia) e filtros (remetente/assunto/destinatário → mover, encaminhar cópia, marcar lido, excluir), aplicados de verdade via Sieve do Dovecot (`doveadm sieve put/activate`, script `amigo-mail-ui`).
- Admin (contas em `ADMIN_EMAILS`, padrão `douglasmarques@portalamigo.com.br`): cadastrar conta, trocar senha, excluir conta, criar/excluir alias, listar contas e aliases — via `docker exec amigo-mail setup ...` com validação estrita.
- **Contas externas (Gmail)**: em Configurações → Contas externas (Gmail), o usuário conecta contas do Gmail/Google Workspace com **senha de app** (`myaccount.google.com/apppasswords`, IMAP `imap.gmail.com:993`). Cada conta sincroniza a caixa de entrada para uma pasta própria (`Gmail <conta>`) dentro da caixa do usuário, a cada `EXTERNAL_SYNC_MINUTES` (padrão 5) e sob demanda ("Sincronizar agora"). Sincronização bidirecional por Message-ID/UID: nova no Gmail entra aqui (teto `EXTERNAL_MAX_IMPORT_PER_SYNC`, padrão 200/rodada, mais recentes primeiro); apagar na pasta da conta move para a lixeira do Gmail e apagar no Gmail move para a lixeira daqui; arquivar propaga como arquivo dos dois lados; lido/não lido sincroniza nos dois sentidos. Desconectar para a sincronização e mantém as mensagens baixadas. Senha de app e senha da caixa local (necessária para o worker) ficam criptografadas AES-256-GCM no JSON do usuário (chmod 600), nunca devolvidas pela API nem logadas. Host IMAP restrito a Gmail por segurança (`ALLOW_CUSTOM_EXTERNAL_IMAP=1` libera outro host só para teste controlado).

## Auditoria 19/12/2026
- A fonte original (`/data/apps/amigo-mail`) não existia mais no Capitão; produção tinha só build Next.js compilado em `/opt/amigo-mail-ui` (login, pastas, busca, contatos, compor com alias). Fonte reconstruída do zero nesta data preservando o básico e adicionando configurações/filtros/encaminhamento/admin.
- `amigo-mail-prov` está ativo mas sem `PROVISION_KEY` no serviço (endpoints admin retornam 401); por isso o admin do webmail usa `docker exec` direto, sem rotacionar/criar chave nova que quebraria a integração do CRM.
- Caixas então: 8 em portalamigo.com.br (douglasmarques, contato, suporte, financeiro, notificacoes, atendimento, cadastro, seguranca) com aliases departamentais copiando para douglasmarques@, e contato@/janiely@monamiatelie.com.br.

## Deploy
Backup de `/opt/amigo-mail-ui`, rsync do Capitão (sem `.git`/`data`), drop-in systemd com `EnvironmentFile`, `systemctl restart amigo-mail-ui`, prova em `/health` e na URL pública. Rollback: restaurar o backup e reiniciar.

## Testes
`npm test` (Sieve, normalização, parse de contas/aliases, validação) + prova E2E em produção com conta temporária criada e excluída no teste.
