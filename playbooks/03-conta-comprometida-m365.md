# 03 — Conta comprometida no Microsoft 365

## Gatilho
- Alerta do Entra ID: "múltiplas falhas de MFA seguidas de sucesso", "login de país incomum", "impossible travel".
- Regra de caixa de entrada nova que encaminha ou apaga e-mails.
- Usuário avisa que recebeu notificações de MFA que não pediu.
- Veio do [playbook 01](01-phishing.md): alguém digitou a senha numa página falsa.

## Primeiros 5 minutos
1. **Qual conta?** Que área (Financeiro, diretoria, TI)? Contas que movimentam dinheiro ou têm privilégio sobem a prioridade.
2. **De onde veio o login?** IP, país, aplicativo. Compare com o "normal" dessa pessoa.
3. **Houve sucesso** (`resultType 0`) vindo da origem suspeita?
4. **O que a conta fez depois?** Regras de e-mail, e-mails lidos ou enviados.

## Investigação

**1. Leia os códigos do Entra ID (`resultType`):**

| Código | Significado | O que pensar |
|---|---|---|
| `0` | sucesso | normal, **se o contexto for normal** |
| `50126` | senha ou usuário errado | 1 vez = distração; muitas = ataque |
| `50074` / `50076` | **senha certa**, falta o MFA | vindo de IP estranho: a senha já está com outra pessoa |
| `500121` | MFA negado | a dona da conta recusou a notificação |
| `50053` | conta bloqueada | muitas tentativas |

**2. Reconheça o padrão:**
- **Password spraying:** muitas contas, 1 tentativa cada, de um mesmo IP (veja o [playbook 02](02-brute-force-e-spraying.md)).
- **MFA fatigue:** `50074` → vários `500121` → `0`. O atacante insiste nas notificações até a pessoa aprovar uma por cansaço ou engano.
- **País incomum:** login com sucesso de onde a empresa não opera, sem falhas antes. Pode ser viagem ou VPN: confirme.

**3. O que foi feito depois do login?** No log de auditoria (Exchange/Unified Audit Log):

| Operação | Sinal de alerta |
|---|---|
| `New-InboxRule` / `Set-InboxRule` | encaminha para **fora** da empresa, apaga ou move para RSS/Arquivo, **nome escondido** (`.`, `..`), filtra "pagamento/boleto/fatura" |
| `Set-Mailbox` | `ForwardingSmtpAddress` para endereço externo |
| `MailItemsAccessed` | centenas de e-mails lidos em minutos |
| `Consent to application` | app OAuth autorizado (persistência que sobrevive à troca de senha) |

Uma regra que desvia e esconde e-mails de pagamento é o começo de uma **fraude de pagamento (BEC)**: o atacante lê as cobranças e manda boletos falsos aos clientes ou fornecedores.

```kql
SigninLogs
| where IPAddress == "203.0.113.88"
| summarize tentativas = count(), usuarios = dcount(UserPrincipalName) by ResultType

SigninLogs
| where UserPrincipalName == "ana.souza@empresa.example"
| project TimeGenerated, IPAddress, Location, ResultType, AppDisplayName

OfficeActivity
| where UserId == "ana.souza@empresa.example" and Operation in ("New-InboxRule", "Set-InboxRule", "Set-Mailbox", "MailItemsAccessed")
| project TimeGenerated, Operation, ClientIP, Parameters
```

**4. Escopo:** as outras contas testadas pela mesma origem tiveram `50074` (senha certa)? A conta comprometida mandou e-mails para clientes ou colegas depois do acesso?

## Com o notebook
Use o [notebook de autenticação](../notebooks/triagem_autenticacao.ipynb) com o CSV de logins (e, se tiver, a auditoria no mesmo arquivo). No ticket, confira:
- **"O que os códigos do Entra ID mostram":** senha CERTA para quem, quantos MFA negados, países;
- **Linha do tempo:** senha aceita → MFA negados → login → regra criada;
- **"Ações na caixa de e-mail depois do login":** as marcadas com ⚠️;
- **Enriquecimento:** o e-mail externo que recebe as mensagens desviadas também é IOC.

Ajuste no topo do notebook: `PAISES_ESPERADOS` (países onde a empresa opera) e `DOMINIO_EMPRESA`.

## Como classificar

| Classificação | Exemplo |
|---|---|
| **TP** | spraying + MFA fatigue + login de país estrangeiro + regra que encaminha e apaga e-mails de pagamento |
| **FP** | alerta de país incomum causado por um IP mal geolocalizado da própria empresa (confirme o IP) |
| **Benigno-TP** | funcionária em viagem que confirmou o acesso pelo telefone |
| **Inconclusivo** | login de outro país, sem falhas nem ações estranhas, e o usuário ainda não respondeu |

## Severidade e escalonamento
- **Média:** login de país incomum, sem outros sinais (confirmar com o usuário).
- **Alta:** senha aceita (`50074`) de origem de ataque, mesmo que o MFA tenha segurado.
- **Crítica:** login com sucesso depois de spraying ou MFA fatigue, ou regra maliciosa criada.

**Escalar ao N2 imediatamente quando:** houve sucesso suspeito ou regra maliciosa.
**Confirmar com o usuário** sempre **por outro canal** (telefone, Teams), nunca respondendo pelo e-mail da conta suspeita.
**Ações do N2:** revogar sessões e tokens, trocar a senha, refazer o cadastro do MFA, remover regras e apps OAuth, bloquear o IP, avisar a área afetada sobre pedidos de pagamento.

## Ticket (mínimo)
Conta e área, origem (IP, país), linha do tempo em BRT (senha aceita, MFA negados, sucesso, ações), regras criadas com os parâmetros, e-mails externos envolvidos (defangados), outras contas alvo, decisão e lacunas (e-mails enviados, apps autorizados).

## ATT&CK
T1110.003 (Password Spraying) · T1621 (MFA Request Generation) · T1078.004 (Valid Accounts: Cloud Accounts) · T1114.003 (Email Forwarding Rule) · T1564.008 (Email Hiding Rules) · T1114.002 (Remote Email Collection)

## Erros comuns
- Achar que, se o MFA segurou, está tudo bem: a **senha já foi descoberta**.
- Ler `50074` como falha: significa que a **senha estava certa**.
- Esquecer a auditoria da caixa de e-mail e olhar só os logins.
- Confirmar com o usuário pelo próprio e-mail comprometido.
- Chamar o IP público da empresa de "IP interno": ele é público, só que é o IP de saída do escritório.
