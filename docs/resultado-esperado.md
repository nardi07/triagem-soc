# Resultado esperado dos logs de teste

Todos os dados são fictícios (IPs de documentação, usuários e hosts inventados). Os comandos maliciosos aparecem só como **rastro no log**, nada executa.

Os logs ficam em [`logs_teste/`](../logs_teste) e a saída real de alguns deles em [`exemplos_saida/`](../exemplos_saida). Suba **um arquivo por vez**. Se já houver outro log na pasta 📁 do Colab, o notebook usa o mais recente; para escolher pelo botão, mude `NOVO_UPLOAD = True` no topo.

## triagem_autenticacao.ipynb

### teste_autenticacao_1_madrugada.csv / .xlsx (21 linhas + 1 bloqueio 4740)

| IP | Resultado esperado |
|---|---|
| 203.0.113.88 | **MÉDIA** · Brute Force (sem sucesso) · escalado ao N2 · RDP exposto à internet · T1110.001 + T1133 · suporte.ti bloqueada |
| 10.30.9.40 | **BAIXA** · Conta desativada em uso · **Inconclusivo** · intervalo de ~30 min · chamado para o TI |
| 10.30.1.5 / 10.30.2.15 / 10.30.4.21 | Benigno, sem ticket (backup, Marina, Rafael) |

Total: **2 tickets**.

### teste_autenticacao_2_fernanda.csv

| IP | Resultado esperado |
|---|---|
| 10.20.8.112 | **CRÍTICA** · Password Spraying → Conta Comprometida (fernanda.lima) · contas inexistentes: admin, backup · T1110.003 + T1078 |

Total: **1 ticket**.

### teste_autenticacao_3_ssh_e_chave_valor.log / teste_autenticacao_3_colado_no_word.docx (formatos sshd e chave=valor)

| IP | Resultado esperado |
|---|---|
| 198.51.100.23 | **CRÍTICA** · Password Spraying → Conta Comprometida (deploy) · contas inexistentes: admin, oracle, test, ubuntu |
| 10.30.7.7 | **BAIXA** · Conta desativada em uso (svc_antigo) · Inconclusivo · intervalo de ~20 min |
| 10.30.0.1 | **Benigno**: 6 erros espalhados em 6 horas (cara de VPN/NAT), fora da janela de 15 min. *Antes da correção saía como CRÍTICA.* |
| 10.30.5.10 | Benigno: logon SSH normal por chave |

Total: **2 tickets**.

### teste_autenticacao_4_microsoft365.csv (Microsoft 365: logins do Entra ID + auditoria da caixa de e-mail)

| IP | Resultado esperado |
|---|---|
| 203.0.113.140 | **CRÍTICA** · Password Spraying → MFA Fatigue → Conta Comprometida (vera.lins) → regra que encaminha e-mails de pagamento para fora e os esconde; 540 e-mails lidos |
| 192.0.2.80 | **MÉDIA** · login com sucesso de Portugal, sem falhas: Inconclusivo, confirmar com o usuário |
| 198.51.100.60 | Benigno: escritório (BR-SC); a regra "Fornecedores" da renata.dias é comum |

Total: **2 tickets**.

## triagem_processos.ipynb

### teste_processos.csv / .xlsx / teste_processos_tabela_no_word.docx (Sysmon evento 1)

| Host | Resultado esperado |
|---|---|
| HOST-B | **CRÍTICA** · Word → PowerShell oculto com `-enc` (decodifica o `DownloadString`), rajada de reconhecimento (whoami, net group, nltest) e mimikatz rodando de `C:\Users\Public` |
| HOST-C | **CRÍTICA** · `vssadmin delete shadows` + `bcdedit recoveryenabled No` (preparação de ransomware) |
| HOST-E | **ALTA** · "FlashPlayer_update.exe" baixado pelo Chrome em Downloads + tarefa agendada apontando para `C:\Users\Public` |
| HOST-A | BAIXA, sem ticket (só um `ipconfig /all`; o Teams em AppData está na allowlist) |
| HOST-D | sem sinais (Chrome normal) |

Total: **3 tickets**. Confira também a **árvore de processos** do HOST-B: os três comandos de reconhecimento aparecem juntos, debaixo do mesmo `cmd.exe (PID 4250)`.


As versões em Excel e Word de cada log devem gerar **exatamente os mesmos tickets** que o CSV/LOG correspondente.

### teste_processos_linux.log (sudo e cron do Linux, com dois formatos de data)

| Host | Resultado esperado |
|---|---|
| db01 | **CRÍTICA** · shell reverso pelo cron para 198.51.100.77, `setenforce 0`, leitura do `/etc/shadow`, chave em `authorized_keys`, `sudo` negado para `www-data` |
| web02 | BAIXA, sem ticket: administradora fazendo `apt upgrade` e reiniciando o nginx em horário comercial; o `whoami` aparece só como aviso |

Total: **1 ticket**.

## triagem_email.ipynb

Logs em [`logs_teste/email/`](../logs_teste/email) (empresa fictícia `cooperfrutas.example`). Os anexos de teste são **textos falsos e inofensivos** com nomes de arquivo perigosos.

| Arquivo | Resultado esperado |
|---|---|
| `teste_email_1_credenciais.eml` | **ALTA** · Phishing de credenciais: domínio `cooperfrutas-ti.example` imita a empresa, SPF/DMARC fail, link mostra o webmail mas leva para `cooperfrutas-login.example` |
| `teste_email_2_anexo_malicioso.eml` | **ALTA** · Phishing com anexo: `Nota_Fiscal_2611.pdf.zip` (extensão dupla, com `.pdf.exe` dentro) e `boleto_2611.docm` (macro) |
| `teste_email_3_bec.eml` | **ALTA** · Fraude BEC: "diretor" usando e-mail gratuito, Reply-To para outro domínio, pedido de transferência para nova conta em sigilo (SPF/DKIM/DMARC passam: o e-mail é autenticado, a fraude está no conteúdo) |
| `teste_email_4_legitimo.eml` | **BAIXA** · Sem sinais fortes: comunicação interna autenticada, link para a intranet |
| `teste_email_5_colado.txt` | igual ao 1 (original colado num .txt, com observação antes dos cabeçalhos) |
| `teste_email_6_bec_no_word.docx` | igual ao 3 (original colado num Word) |
