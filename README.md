# Triagem SOC — notebooks de 1 botão para o analista N1

Três notebooks em Python (Google Colab) que leem logs, apontam o que é suspeito e **já entregam o ticket N1 pronto**, com linha do tempo, evidências, ATT&CK, decisão de escalonamento e lacunas.

| Notebook | O que analisa | Abrir |
|---|---|---|
| [`triagem_autenticacao.ipynb`](notebooks/triagem_autenticacao.ipynb) | logins do Windows (4624/4625/4740…), do Linux (sshd) e do **Microsoft 365 / Entra ID** (com a auditoria da caixa de e-mail): brute force, password spraying, MFA fatigue, conta comprometida, login de país incomum, regra que desvia e-mails (BEC), conta desativada em uso | [![Abrir no Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/nardi07/triagem-soc/blob/main/notebooks/triagem_autenticacao.ipynb) |
| [`triagem_email.ipynb`](notebooks/triagem_email.ipynb) | **e-mail suspeito / phishing** (`.eml` ou o original colado em `.txt`/`.docx`): SPF/DKIM/DMARC, From x Return-Path x Reply-To, domínio que imita a empresa, links e anexos (com SHA256), fraude BEC | [![Abrir no Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/nardi07/triagem-soc/blob/main/notebooks/triagem_email.ipynb) |
| [`triagem_processos.ipynb`](notebooks/triagem_processos.ipynb) | o que foi **executado** na máquina. Windows (Sysmon 1 / 4688 / EDR): macro do Office, PowerShell codificado, LOLBins, mimikatz, apagar backups, persistência, reconhecimento. Linux (`sudo` e `cron` do auth.log/syslog): conta criada, conta virando sudo, crontab, `curl \| bash`, rastros apagados, shell reverso | [![Abrir no Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/nardi07/triagem-soc/blob/main/notebooks/triagem_processos.ipynb) |

📄 **Resumo de uma página:** [o que cada notebook detecta](docs/o-que-cada-notebook-detecta.md).

> ⚠️ Ferramentas de **triagem**, feitas para estudo e portfólio. Elas apontam onde olhar e explicam por quê; a conclusão é do analista e o procedimento da empresa prevalece. Todos os dados deste repositório são fictícios.

## Playbooks N1

Os notebooks analisam um log; os **[playbooks](playbooks/README.md)** conduzem o alerta inteiro: primeiros 5 minutos, perguntas da investigação (com KQL e SPL), como classificar, quando escalar, modelo de ticket e erros comuns.

| Playbook | Notebook que ajuda |
|---|---|
| [01 Phishing](playbooks/01-phishing.md) | e-mail |
| [02 Brute force e password spraying](playbooks/02-brute-force-e-spraying.md) | autenticação |
| [03 Conta comprometida no Microsoft 365](playbooks/03-conta-comprometida-m365.md) | autenticação |
| [04 Processo suspeito no Windows](playbooks/04-processo-suspeito.md) | processos |
| [05 Servidor Linux invadido](playbooks/05-servidor-linux-invadido.md) | autenticação + processos |
| [06 Conta desativada em uso](playbooks/06-conta-desativada-em-uso.md) | autenticação |

## Como usar

1. Clique em **Abrir no Colab**.
2. Clique ▶️ e, no botão **Escolher arquivos**, suba o log. Pode ser um dos arquivos de [`logs_teste/`](logs_teste).
3. Leia os tickets na tela.
4. No fim, use os botões **⬇️ Baixar tickets** (.txt) e **⬇️ Baixar Excel** (anonimizado, com cores por severidade).

**Formatos aceitos:** `.txt`, `.log`, `.csv`, Excel `.xlsx` e Word `.docx` (log colado ou em tabela); o de processos também lê `.json`/`.jsonl`. O botão de upload aparece em toda rodada: se um arquivo der erro, rode ▶️ de novo e escolha outro.

**Qual usar?** *Quem tentou entrar e conseguiu?* (e, na nuvem, o que fez na caixa de e-mail) → autenticação (4624/4625, `sshd`, Microsoft 365). *O que foi executado?* → processos (`Image`/`CommandLine`, `sudo`, `cron`). *Esse e-mail é golpe?* → e-mail (`.eml`). Um log de servidor Linux costuma ter os dois: rode o mesmo arquivo nos dois notebooks. Horários em UTC são convertidos para Brasília (UTC-3).

## Exemplo de resultado

Log de entrada (trecho de [`teste_autenticacao_2_fernanda.csv`](logs_teste/autenticacao/teste_autenticacao_2_fernanda.csv)):

```
TimeCreated,EventID,TargetUserName,IpAddress,WorkstationName,LogonType,Status,SubStatus,Reserved
2026-11-20T05:41:02Z,4625,ana.costa,10.20.8.112,-,3,0xC000006D,0xC000006A,-
2026-11-20T05:41:11Z,4625,admin,10.20.8.112,-,3,0xC000006D,0xC0000064,-
...
2026-11-20T05:43:06Z,4624,fernanda.lima,10.20.8.112,-,3,0x0,0x0,-
```

Trecho do ticket gerado:

```
Título:  [CRÍTICA] Password Spraying -> Conta Comprometida · origem 10[.]20[.]8[.]112 (interna)
Conta(s) com logon APÓS as falhas: fernanda.lima  ⚠️ possível comprometimento

O QUE O SUBSTATUS E O LOGONTYPE MOSTRAM
- Motivo das falhas: 8x senha errada, 2x usuário não existe
- Contas que NÃO existem (domínio/sistema): admin, backup (o atacante está chutando nomes)

LINHA DO TEMPO (BRT)
- 20/11/2026 02:41:02 primeira falha a partir de 10[.]20[.]8[.]112
- 20/11/2026 02:43:01 última falha (10ª)
- 20/11/2026 02:43:06 LOGON COM SUCESSO como fernanda.lima

CLASSIFICAÇÃO
- ATT&CK: Credential Access → T1110.003 (Password Spraying) · Initial Access/Persistence → T1078 (Valid Accounts)
DECISÃO
- [x] Escalado ao N2
```

Os tickets e as planilhas completas de cada log de teste estão em [`exemplos_saida/`](exemplos_saida).

## O que cada notebook detecta

### Autenticação

| Situação | Como é classificada | ATT&CK |
|---|---|---|
| 5+ falhas do mesmo IP em 15 min | Brute force · MÉDIA | T1110.001 |
| falhas em 5+ contas diferentes em 15 min | Password spraying · ALTA | T1110.003 |
| ataque seguido de logon com sucesso do mesmo IP | Conta comprometida · CRÍTICA | + T1078 |
| ataque de IP externo por RDP (LogonType 10) | RDP exposto · escalado ao N2 | + T1133 |
| conta desativada em uso (SubStatus `0xC0000072`) | Inconclusivo · chamado para o TI; avisa se o intervalo é regular (automação) | – |
| contas inexistentes (`0xC0000064` / sshd "invalid user") | enumeração de usuários (observação) | – |
| eventos de conta (4740 bloqueio, 4720, 4723, 4767…) | contexto no ticket | – |

**Microsoft 365 / Entra ID** (CSV de logins com `resultType` e, opcionalmente, a auditoria do Exchange no mesmo arquivo):

| Situação | Como é classificada | ATT&CK |
|---|---|---|
| senha certa (`50074`) vinda de origem de ataque ou de país incomum | senha descoberta · ALTA | T1110.003 |
| vários MFA negados (`500121`) para a mesma conta | MFA fatigue | T1621 |
| login com sucesso depois disso | conta comprometida · CRÍTICA | T1078.004 |
| login com sucesso de país fora de `PAISES_ESPERADOS`, sem falhas | Inconclusivo · MÉDIA (confirmar com o usuário) | T1078.004 |
| regra de caixa de entrada que encaminha para fora, apaga/esconde, tem nome escondido ou filtra "pagamento/boleto" | regra maliciosa (fraude BEC) | T1114.003, T1564.008 |
| `MailItemsAccessed` em massa, `Set-Mailbox` com encaminhamento | coleta de e-mails | T1114.002, T1114.003 |

Os limiares (`LIMIAR_FALHAS`, `LIMIAR_SPRAY`, `JANELA_MIN`) ficam no topo do notebook. Contar dentro de uma janela de tempo evita que um IP de VPN/NAT, com erros de vários usuários espalhados no dia, vire "ataque".

### Processos

Cada regra mostra **o fato** (o que o log mostra), **por que preocupa** e **a hipótese benigna**, e soma pontos por host:

| Regra | Exemplo |
|---|---|
| R01 | executável rodando de Downloads, Temp, Public ou AppData (com allowlist para Teams, OneDrive, Zoom…) |
| R02 | "atualização" falsa / software descontinuado (Flash) |
| R03 | extensão dupla (`fatura.pdf.exe`) |
| R04 | janela oculta / instalação silenciosa |
| R05 | Office, PDF ou navegador abrindo shell |
| R06 | PowerShell `-enc` (o notebook **decodifica** o comando) |
| R07 | download e execução (IEX, certutil, bitsadmin, mshta, regsvr32, rundll32, wscript) |
| R08 | roubo de credenciais (mimikatz, dump do LSASS, SAM, ntds.dit) |
| R09 | apagar backups/recuperação (precursor de ransomware) |
| R10 | desligar antivírus/firewall |
| R11 | persistência (tarefa agendada, chave Run, serviço) |
| R12 | processo do sistema fora de `System32` |
| R13 | reconhecimento (whoami, net, nltest…) e rajada de reconhecimento |
| R15 | documento com macro aberto de Downloads/anexo |

**Linux** (linhas `sudo: … COMMAND=` e `CRON[…]: (…) CMD (…)` do `auth.log`/`syslog`):

| Regra | Exemplo |
|---|---|
| L01 | criação de conta local (`useradd`, `adduser`) |
| L02 | conta colocada no grupo `sudo`/`wheel`, edição do sudoers |
| L03 | `crontab` criado/alterado (persistência) |
| L04 | baixa e executa na hora (`curl`/`wget` + `sh`) |
| L05 | arquivo (oculto) em `/tmp`, `/var/tmp`, `/dev/shm` |
| L06 | histórico de comandos ou logs apagados |
| L07 | chave SSH adicionada (`authorized_keys`) |
| L08 | shell reverso (`/dev/tcp`, `nc -e`, `mkfifo`) |
| L09 | desligar auditoria/firewall/antivírus (`setenforce 0`, `systemctl stop auditd`) |
| L10 | acesso ao `/etc/shadow` |
| L11 | bit SUID ligado ou `sudo` abrindo terminal de root |
| L12 | tentativa de `sudo` negada |

O ticket inclui a **árvore de processos** (pai → filho), os IOCs defangados e consultas KQL/SPL para o próximo passo.

## Estrutura

```
notebooks/        os três notebooks
logs_teste/       logs fictícios em CSV, LOG, Excel e Word para testar
exemplos_saida/   tickets (.txt) e planilhas (.xlsx) gerados a partir dos logs de teste
playbooks/        guias de procedimento N1 para cada tipo de alerta
docs/             resultado esperado de cada teste e tickets N1 de referência
```

- [`docs/o-que-cada-notebook-detecta.md`](docs/o-que-cada-notebook-detecta.md): resumo de uma página com tudo o que cada notebook detecta.
- [`docs/resultado-esperado.md`](docs/resultado-esperado.md): o que cada log de teste deve gerar.
- [`docs/tickets-exemplo.md`](docs/tickets-exemplo.md): tickets N1 escritos à mão para os casos de autenticação, como referência de documentação.

## Privacidade (LGPD)

- O **Excel sai anonimizado** por padrão (`ANONIMIZAR_EXCEL = True`): usuários viram `USER001` e IPs internos viram `10.99.x.x`; no de processos, as máquinas também viram `HOST-A`. IPs externos, hashes e URLs do atacante ficam, porque são IOCs.
- Os **tickets em .txt têm os nomes reais**, porque são para uso interno. Anonimize antes de compartilhar fora da empresa.
- **Nunca suba logs reais para este repositório**, nem anonimizados.

## Limitações

- São heurísticas: não substituem SIEM, EDR nem a análise do analista.
- Cada notebook vê uma fonte só (autenticação **ou** processos); não cruza com rede, proxy, firewall ou e-mail.
- No Linux, o de processos vê só o que passou pelo `sudo` e pelo `cron`; comandos digitados sem `sudo` precisam de `auditd` ou EDR.
- O de e-mail **não abre links nem anexos** (por segurança): reputação, sandbox e o conteúdo real dos anexos ficam com o analista. Ele não lê `.msg` do Outlook: salve como `.eml`.
- O de autenticação agrupa por IP de origem: um ataque distribuído por muitos IPs, com poucas tentativas cada, não aparece como um ataque só.
- Com NLA ativada, falhas de RDP podem aparecer como LogonType 3; nesse caso o aviso de "RDP exposto" não aparece.
- Não há baseline do ambiente (horários normais, contas de serviço, IPs de VPN).

## Licença

MIT. Veja [LICENSE](LICENSE).
