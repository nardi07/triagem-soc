# 05 — Servidor Linux invadido

## Gatilho
- Alerta "Linux: login SSH bem-sucedido após múltiplas falhas".
- Comando estranho executado com `sudo`, tarefa nova no `cron`, conta nova criada.

## Primeiros 5 minutos
1. **Qual servidor e para que ele serve?** Servidor de produção sobe a prioridade.
2. **Levante o "normal" de cada conta:** quem entra, de onde, a que horas e como (senha ou chave). Sem isso, não dá para saber o que é estranho.
3. **Leia o `auth.log` e o `syslog`** do período: eles contam a entrada (SSH) **e** o que foi feito (sudo, cron).
4. **Horário:** o syslog usa o horário do servidor (confira o fuso) e não traz o ano.

## Investigação

**1. Por onde entraram?** (linhas `sshd`)
- `Failed password for invalid user X`: usuário que não existe (enumeração).
- Várias `Failed password` seguidas de `Accepted password` **do mesmo IP** = senha descoberta.
- Compare com o normal: a conta costuma entrar por **chave** (`publickey`) e de repente entrou por **senha**? De um IP fora da VPN? De madrugada?

**2. O que fizeram lá dentro?** (linhas `sudo: … COMMAND=` e `CRON[…]: … CMD (…)`)

| Comando | O que significa |
|---|---|
| `useradd` / `adduser` | conta nova para voltar depois (T1136.001) |
| `usermod -aG sudo` | a conta virou administradora (T1098) |
| `crontab -e`, arquivos em `/etc/cron*` | tarefa automática: persistência (T1053.003) |
| `curl … \| bash`, `wget … && sh` | baixa e executa um script (T1105, T1059.004) |
| arquivo começando com `.` em `/tmp` ou `/dev/shm` | arquivo escondido (T1564.001) |
| `rm .bash_history`, `history -c` | apagando rastros (T1070.003) |
| `authorized_keys` | chave SSH plantada (T1098.004) |
| `/dev/tcp/`, `nc -e`, `bash -i >&` | shell reverso (T1059.004) |

**3. Compare com as tarefas conhecidas:** um `CRON` rodando o backup oficial é normal; um `CRON` rodando `curl` de um domínio estranho, não.

**4. Escopo:** o mesmo IP entrou em outros servidores? A conta criada aparece em outras máquinas?

```bash
grep -E 'sshd.*(Failed|Accepted)' /var/log/auth.log     # quem tentou e quem entrou
grep -E 'sudo:|CRON' /var/log/auth.log /var/log/syslog  # o que foi executado
sudo crontab -l -u root; ls -la /etc/cron* /var/spool/cron/crontabs
getent passwd conta_nova; id conta_nova; last -i suporte
```

```kql
Syslog
| where Computer == "srv-app01" and (ProcessName == "sudo" or ProcessName == "CRON" or ProcessName == "sshd")
| project TimeGenerated, ProcessName, SyslogMessage
```

## Com o notebook
Rode **o mesmo arquivo nos dois notebooks**:
1. [Autenticação](../notebooks/triagem_autenticacao.ipynb) → **por onde entraram**: falhas, sucesso, contas inexistentes.
2. [Processos](../notebooks/triagem_processos.ipynb) → **o que fizeram**: regras L01 a L12 (conta criada, sudo, cron, `curl | bash`, histórico apagado…).

Junte as duas respostas numa **linha do tempo única**: entrada → ações → saída. O notebook de processos avisa quando o arquivo também tem logins SSH.

## Como classificar

| Classificação | Exemplo |
|---|---|
| **TP** | IP externo acerta a senha da conta terceirizada de madrugada e, em minutos, cria conta com sudo, mexe no cron e apaga o histórico |
| **FP** | alerta de "sudo de madrugada" que era o backup oficial rodando pelo cron |
| **Benigno-TP** | administradora fazendo `apt upgrade` com chamado aberto |
| **Inconclusivo** | login por senha de uma conta que normalmente usa chave, sem comandos depois: confirmar com o dono |

## Severidade e escalonamento
- **Alta:** login suspeito com sucesso, sem ações confirmadas.
- **Crítica:** conta criada ou promovida, persistência (cron, chave SSH), download e execução, ou rastros apagados.

**Escalar ao N2 imediatamente** quando houver login suspeito com sucesso ou qualquer persistência.
**Ações do N2:** isolar o servidor, remover a conta criada, o cron e as chaves, trocar as senhas, bloquear o IP, analisar o script baixado.

## Ticket (mínimo)
Servidor, conta usada para entrar, origem (IP), linha do tempo em BRT (falhas, sucesso, cada comando), contas criadas, tarefas agendadas, URLs e arquivos defangados, decisão e lacunas (comandos sem sudo não aparecem no log).

## ATT&CK
T1110 (força bruta) · T1078 (conta válida) · T1136.001 · T1098 · T1053.003 · T1105 · T1059.004 · T1564.001 · T1070.003 · T1098.004

## Erros comuns
- Olhar só o SSH e não ler o que veio depois (sudo, cron).
- Não comparar com o "normal" de cada conta.
- Achar que o log mostra tudo: comandos digitados **sem sudo** não aparecem no `auth.log`. Peça `auditd` ou EDR.
- Esquecer que o ataque pode ter deixado uma porta aberta (conta, chave, cron) mesmo depois de a sessão terminar.
