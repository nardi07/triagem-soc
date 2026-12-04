# O que cada notebook detecta

Os três notebooks respondem, cada um, a **uma pergunta**:

| Notebook | Pergunta | Lê |
|---|---|---|
| [`triagem_autenticacao`](../notebooks/triagem_autenticacao.ipynb) | **Quem tentou entrar? Conseguiu?** | logins do Windows, do Linux (SSH) e do Microsoft 365 |
| [`triagem_processos`](../notebooks/triagem_processos.ipynb) | **O que foi executado na máquina?** | processos do Windows e comandos do Linux (`sudo`, `cron`) |
| [`triagem_email`](../notebooks/triagem_email.ipynb) | **Esse e-mail é golpe?** | o `.eml` ou o original colado em `.txt`/`.docx` |

**Para guardar:** autenticação = **porta de entrada** · processos = **o que fizeram lá dentro** · e-mail = **como a isca chegou**. Num ataque completo (phishing → senha roubada → login → comandos), você usa os três.

---

## 1. Autenticação — *"Quem tentou entrar? Conseguiu?"*

**Fontes:** Windows (4624, 4625, 4740 e eventos de conta), Linux (`sshd` no `auth.log`) e Microsoft 365 / Entra ID (CSV de logins com `resultType` + auditoria da caixa de e-mail).

| Detecta | Como reconhece | Severidade |
|---|---|---|
| **Brute force** | 5+ falhas do mesmo IP em 15 min | Média |
| **Password spraying** | falhas em 5+ contas diferentes em 15 min | Alta |
| **Conta comprometida** | ataque seguido de **login com sucesso** do mesmo IP | **Crítica** |
| **Senha descoberta (nuvem)** | `50074` (senha certa, falta o MFA) vindo de origem de ataque | Alta |
| **MFA fatigue** | vários `500121` (MFA negado) na mesma conta | entra na conta comprometida |
| **Login de país incomum** | sucesso de fora de `PAISES_ESPERADOS`, sem falhas antes | Média (confirmar com o usuário) |
| **Regra maliciosa no e-mail (BEC)** | regra que encaminha para fora, apaga, tem nome escondido ou filtra "pagamento" | Alta/Crítica |
| **Conta desativada em uso** | SubStatus `0xC0000072`, com aviso de intervalo fixo (automação) | Baixa · Inconclusivo |
| **Sinais extras** | contas inexistentes (enumeração), contas bloqueadas, RDP exposto à internet | observações no ticket |

Os limiares são contados **dentro de uma janela de 15 min** (`JANELA_MIN`): um IP de VPN/NAT com erros espalhados no dia não vira ataque.

Playbooks: [02](../playbooks/02-brute-force-e-spraying.md) · [03](../playbooks/03-conta-comprometida-m365.md) · [05](../playbooks/05-servidor-linux-invadido.md) · [06](../playbooks/06-conta-desativada-em-uso.md)

---

## 2. Processos — *"O que foi executado na máquina?"*

**Fontes:** Windows (Sysmon evento 1, 4688, EDR) e Linux (linhas `sudo: … COMMAND=` e `CRON[…]: (…) CMD (…)`).

### Windows (R01–R15)

| Grupo | O que detecta |
|---|---|
| **Entrada** | Office, PDF ou navegador abrindo shell (R05); documento com macro vindo de Downloads/anexo (R15) |
| **Disfarce** | executável em Downloads/Temp/AppData (R01); "atualização" falsa (R02); extensão dupla `fatura.pdf.exe` (R03); janela oculta ou instalação silenciosa (R04); processo de sistema fora do `System32` (R12) |
| **Execução** | PowerShell `-enc` **decodificado** (R06); baixar e executar com LOLBins: `certutil`, `bitsadmin`, `mshta`, `regsvr32`, `rundll32` (R07) |
| **Pós-invasão** | roubo de credenciais: mimikatz, LSASS, SAM (R08); **apagar backups**, precursor de ransomware (R09); desligar antivírus/firewall (R10); persistência: tarefa agendada, chave Run, serviço (R11); reconhecimento: `whoami`, `net`, `nltest`, e rajada de reconhecimento (R13) |

### Linux (L01–L12)

| Regra | O que detecta |
|---|---|
| L01 | criação de conta local (`useradd`, `adduser`) |
| L02 | conta colocada no grupo `sudo`/`wheel`, edição do sudoers |
| L03 | `crontab` criado/alterado (persistência) |
| L04 | baixa e executa na hora (`curl`/`wget` + `sh`) |
| L05 | arquivo (oculto) em `/tmp`, `/var/tmp`, `/dev/shm` |
| L06 | histórico de comandos ou logs apagados |
| L07 | chave SSH adicionada (`authorized_keys`) |
| L08 | shell reverso (`/dev/tcp`, `nc -e`, `mkfifo`) |
| L09 | auditoria/firewall/antivírus desligados |
| L10 | acesso ao `/etc/shadow` |
| L11 | bit SUID ou `sudo` abrindo terminal de root |
| L12 | tentativa de `sudo` negada |

**Extras:** árvore de processos (quem abriu quem), pontuação por máquina e, em cada achado, **fato → por que preocupa → hipótese benigna**.

Playbooks: [04](../playbooks/04-processo-suspeito.md) · [05](../playbooks/05-servidor-linux-invadido.md)

---

## 3. E-mail — *"Esse e-mail é golpe?"*

**Fontes:** `.eml` (o ideal) ou o original colado em `.txt`/`.docx`. Um ou vários e-mails por vez. `.msg` do Outlook: salve como `.eml`.

| Regra | O que detecta | Peso |
|---|---|---|
| **E01–E03** | SPF, DKIM e DMARC falhando (e DKIM válido mas de outro domínio) | +1 a +4 |
| **E04** | From diferente do Return-Path (envelope) | +2 |
| **E05** | Reply-To mandando a resposta para outro endereço | +2/+3 |
| **E06** | domínio que **imita** a empresa ou um fornecedor (`empresa-ti`, `rn`↔`m`, `0`↔`o`) | +5 |
| **E07** | nome exibido enganoso, ou "diretor"/"financeiro" escrevendo de e-mail gratuito | +3 |
| **E08** | linguagem de golpe: urgência, dinheiro, pedido de senha | +1 a +4 |
| **E09** | link suspeito: texto diferente do destino, IP, encurtador, punycode, login fora de domínio confiável | até +6 |
| **E10** | anexo perigoso: extensão dupla, executável, macro, `.zip` com executável dentro, HTML | até +7 |
| **E12** | fraude **BEC**: nova conta bancária, favor urgente, sigilo | +4 |
| **E13** | finge ser da **própria empresa** e falha na autenticação | +4 |

Classifica o tipo (**credenciais**, **anexo malicioso**, **BEC**, **spoofing** ou **sem sinais fortes**), mostra o caminho (`Received`, de baixo para cima), calcula o **SHA256** dos anexos e monta a tabela de IOCs. **Nunca abre links nem anexos.**

Os pesos são de propósito desiguais: sinais fracos sozinhos (como a linguagem, E08) não fecham o caso; o que fecha é a **combinação** com sinais fortes (domínio imitando, DMARC falhando, link enganoso, anexo executável).

Playbook: [01](../playbooks/01-phishing.md)

---

## O que nenhum dos três detecta (ainda)

- **Rede, firewall, proxy e DNS:** varredura de portas, beaconing, envio de dados para fora.
- **Comandos Linux digitados sem `sudo`:** precisa de `auditd` ou EDR.
- **Reputação real** de IPs, domínios e hashes: o notebook prepara a tabela, a consulta é com o analista.
- **Escopo:** quem mais recebeu, quem clicou, quem digitou a senha. Isso se busca no SIEM.

> Os notebooks são ferramentas de **triagem**: apontam onde olhar e explicam por quê. A conclusão é do analista, e o procedimento da empresa prevalece.
