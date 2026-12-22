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
- **Resiliência do sync externo (21/12/2026)**: falha de uma mensagem não trava a conta — ela fica em `failedImports` (fora do `map`, portanto nunca é tratada como apagada no Gmail), com nova tentativa automática em 1h/6h/24h, e as demais mensagens seguem sincronizando. Mensagem acima de `EXTERNAL_MAX_MESSAGE_BYTES` (padrão 50 MiB) é adiada sem baixar e mantida no Gmail. Erro guardado/logado inclui o detalhe IMAP (`responseText`), sem senha. Falha da conta inteira tem backoff (senha de app recusada: 6h, com instrução de recolocar em Configurações → Contas externas (Gmail); rede/servidor: 15min→6h); "Sincronizar agora", reconectar ou reativar a conta forçam a tentativa. O servidor local precisa aceitar 50 MB (`quota_mail_size`/`message_size_limit`, ver repo `amigo-mail-server`).

## Auditoria 19/12/2026
- A fonte original (`/data/apps/amigo-mail`) não existia mais no Capitão; produção tinha só build Next.js compilado em `/opt/amigo-mail-ui` (login, pastas, busca, contatos, compor com alias). Fonte reconstruída do zero nesta data preservando o básico e adicionando configurações/filtros/encaminhamento/admin.
- `amigo-mail-prov` está ativo mas sem `PROVISION_KEY` no serviço (endpoints admin retornam 401); por isso o admin do webmail usa `docker exec` direto, sem rotacionar/criar chave nova que quebraria a integração do CRM.
- Caixas então: 8 em portalamigo.com.br (douglasmarques, contato, suporte, financeiro, notificacoes, atendimento, cadastro, seguranca) com aliases departamentais copiando para douglasmarques@, e contato@/janiely@monamiatelie.com.br.

## Deploy
Backup de `/opt/amigo-mail-ui`, rsync do Capitão (sem `.git`/`data`), drop-in systemd com `EnvironmentFile`, `systemctl restart amigo-mail-ui`, prova em `/health` e na URL pública. Rollback: restaurar o backup e reiniciar.

## Testes
`npm test` (Sieve, normalização, parse de contas/aliases, validação) + prova E2E em produção com conta temporária criada e excluída no teste.

## Incidente 21/12/2026 — sync Gmail travado em mensagem grande
- Sintoma: uma conta Gmail repetia `external sync ... Command failed` a cada 5 minutos desde 19/12 17:55 (-03); as outras duas contas sincronizavam normal e a senha de app estava válida (conexão IMAP OK).
- Causa provada: a próxima mensagem a importar tinha 13.088.071 bytes e o Dovecot local recusava o APPEND (`quota_mail_size = 10M`): "Mail size is larger than the maximum size allowed by server configuration". O código abortava a rodada inteira nessa mensagem, descartava o `responseText` (só guardava "Command failed") e tentava a mesma mensagem a cada 5 minutos, sem importar as seguintes nem reconciliar lido/apagar/arquivar.
- Correção: limite local para 50 MB (repo `amigo-mail-server`, `user-patches.sh`) + resiliência por mensagem e backoff da conta descritos acima, com testes (18/18).


## Definir senha temporário (21/12/2026)
- Rota `/definir-senha/<token>` desativada por padrão: só funciona se existir `DATA_DIR/password-setup.json` com hash SHA-256 do token, e-mail, nome e expiração curta.
- Uso único: sucesso, conta já existente ou expiração removem o arquivo do token; senha vai por stdin ao container, nunca para log/GitHub/memória.
- Criação não sobrescreve caixa existente, grava nome de exibição nas configurações do usuário e prova login IMAP + envio/recebimento interno antes da tela de sucesso.
- Correção 21/12/2026: WebViews podem enviar `Origin: null` no POST legítimo; a rota aceita origem ausente/`null` somente com token CSRF HMAC de uso vinculado ao link temporário, mantendo rejeição de origem cruzada, expiração, uso único e limite de tentativas.
- Modo `reset` (21/12/2026): `password-setup.json` com `"mode":"reset"` redefine a senha de caixa existente via `setup email update` (senha por stdin), sem apagar caixa/mensagens, provando login IMAP sem enviar mensagem nova; sem o campo, o modo continua `create` e não sobrescreve caixa existente. O CSRF é vinculado ao modo. Trava anti envio duplicado: um segundo POST enquanto o primeiro processa (criação/prova leva segundos) recebe 409 sem consumir o link — foi o que mostrou "conta já existe" em 21/12/2026 depois de a caixa agropecuariaomel@ já ter sido criada pelo primeiro envio.

## Olhinho mostrar/ocultar senha — 21/12/2026

A pedido de Douglas, o login do Amigo Mail (`public/index.html`) ganhou botão olhinho acessível (aria-label Mostrar/Ocultar senha, `aria-pressed`, `type=button`) que alterna password/text sem enviar o formulário. Testes 21/21. Deploy LocaCloud (backup + rsync + restart amigo-mail-ui).

## Pré-deploy e deploy seguro — 21/12/2026
- Único comando antes de qualquer deploy: `scripts/predeploy.sh` (trava flock, aborta em árvore git suja/erro; `--simulate-failure` prova o aborto). Checa sintaxe, marcador do frontend e `npm test` (21/21 em 21/12). Sem migrações (estado JSON no DATA_DIR de produção).
- Deploy/rollback no topo de `scripts/predeploy.sh`. Prova 21/12: pré-deploy OK, simulação exit 1, webmail 200+marcador. Sem deploy nesta rodada.

## Caixa capitao@portalamigo.com.br — 22/12/2026
- A pedido de Douglas, criada a caixa independente `capitao@portalamigo.com.br` (nome de exibição Capitã) no docker-mailserver da LocaCloud, sem alias para douglasmarques@ e sem alterar as demais caixas.
- Senha forte gerada no servidor Capitão e guardada só no cofre (`~/.config/tropa-cofre/segredos/capitao-mail-senha.envelope.json`, envelope AES-256-GCM/RSA-OAEP igual ao padrão Zernio; leitor `ler-capitao-mail-senha.mjs`). Valor nunca em chat/log/Git.
- Prova 22/12/2026: login IMAP (993) e webmail `/api/login` 200; envio autenticado SMTP 587 para douglasmarques@portalamigo.com.br entregue (Postfix status=sent, assunto "[Teste Amigo Mail] Caixa da Capita criada"); recebimento provado com mensagem de teste na INBOX via IMAP. Primeira tentativa IMAP logo após criar deu unknown user (propagação do userdb); segundos depois OK.
