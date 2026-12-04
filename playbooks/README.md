# Playbooks SOC N1

Guias de procedimento para o analista N1: **o que fazer, em que ordem e quando escalar** diante de cada tipo de alerta. Os notebooks deste repositório **analisam um log**; os playbooks **conduzem o alerta inteiro**, do primeiro minuto ao ticket.

> ⚠️ Modelos para estudo e portfólio. Na empresa, **o playbook oficial sempre prevalece**. Ações de contenção (bloquear, resetar senha, isolar host) são decisão do N2/N3: o N1 recomenda, documenta e escala.

## Índice

| # | Playbook | Quando usar | Notebook que ajuda |
|---|---|---|---|
| 01 | [Phishing](01-phishing.md) | e-mail suspeito reportado ou bloqueado | [e-mail](../notebooks/triagem_email.ipynb) |
| 02 | [Brute force e password spraying](02-brute-force-e-spraying.md) | muitas falhas de logon de uma origem | [autenticação](../notebooks/triagem_autenticacao.ipynb) |
| 03 | [Conta comprometida no Microsoft 365](03-conta-comprometida-m365.md) | MFA negado várias vezes, login de país incomum, regra de e-mail nova | [autenticação](../notebooks/triagem_autenticacao.ipynb) |
| 04 | [Processo suspeito no Windows](04-processo-suspeito.md) | Office abrindo shell, PowerShell codificado, LOLBins | [processos](../notebooks/triagem_processos.ipynb) |
| 05 | [Servidor Linux invadido](05-servidor-linux-invadido.md) | login SSH após falhas, sudo e cron estranhos | [autenticação](../notebooks/triagem_autenticacao.ipynb) **+** [processos](../notebooks/triagem_processos.ipynb) |
| 06 | [Conta desativada em uso](06-conta-desativada-em-uso.md) | tentativas com conta de ex-funcionário | [autenticação](../notebooks/triagem_autenticacao.ipynb) |

## Estrutura de todos os playbooks

1. **Gatilho:** qual alerta abre o playbook.
2. **Primeiros 5 minutos:** o que conferir antes de qualquer outra coisa.
3. **Investigação:** as perguntas que o N1 precisa responder, com consultas KQL (Sentinel) e SPL (Splunk).
4. **Com o notebook:** qual usar e o que olhar no ticket que ele gera.
5. **Como classificar:** TP, FP, benigno-TP ou inconclusivo, com exemplos.
6. **Severidade e escalonamento:** quando escalar ao N2 e quando fechar.
7. **Ticket:** o mínimo que precisa estar escrito.
8. **ATT&CK** e **erros comuns**.

## Regras que valem para todos

- **Fato x inferência.** Escreva "o log mostra…" e, separado, "isso sugere…".
- **Fuso horário.** Logs costumam vir em UTC (final `Z`); Brasília é UTC−3. Converta antes de montar a linha do tempo.
- **Contexto antes da conclusão.** O comportamento é normal para essa conta, esse horário e esse ativo?
- **IOCs defangados** no ticket: `203[.]0[.]113[.]88`, `hxxps://site[.]example`.
- **Nunca feche como falso positivo por falta de dados.** Sem dados é *inconclusivo*: escale ou peça mais logs.
- **"Nenhum evento reconhecido" no notebook não quer dizer log limpo**: quer dizer que ele não lê aquele formato. Analise à mão.
- **Ao escalar, diga:** o que viu, o que já verificou, o que não conseguiu verificar e por que é relevante.

## Matriz de severidade

| | Ativo comum | Ativo crítico / VIP / admin |
|---|---|---|
| Tentativa bloqueada | Baixa | Média |
| Atividade suspeita sem execução/acesso | Média | Alta |
| Execução ou acesso confirmado | Alta | Crítica |
| Exfiltração, ransomware, admin de domínio | Crítica | Crítica |
