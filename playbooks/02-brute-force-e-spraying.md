# 02 — Brute force e password spraying

## Gatilho
- Alerta "Multiple Failed Logons" ou "Password spray detected".
- Muitos eventos **4625** (Windows), `Failed password` (Linux/SSH) ou `50126` (Entra ID) de uma mesma origem.

## Primeiros 5 minutos
1. **Origem:** qual IP? É **externo** (internet) ou **interno** (outra máquina da rede, VPN)?
2. **Alvo:** qual servidor ou serviço? RDP, SSH, VPN, Microsoft 365?
3. **Horário em BRT:** dentro ou fora do expediente?
4. **A pergunta mais importante:** depois das falhas, **houve algum sucesso** (4624, `Accepted`, `0`) **da mesma origem**?

## Investigação

**1. Brute force ou spraying?**

| | Brute force | Password spraying |
|---|---|---|
| Padrão | muitas senhas contra **uma** conta | uma senha contra **muitas** contas |
| Efeito | costuma **bloquear** a conta (4740) | evita bloqueio |
| ATT&CK | T1110.001 | T1110.003 |

**2. O que o SubStatus e o LogonType contam (Windows 4625):**

| Campo | Valor | Significado |
|---|---|---|
| SubStatus | `0xC000006A` | senha errada (a conta existe) |
| SubStatus | `0xC0000064` | usuário não existe: o atacante está chutando nomes (enumeração) |
| SubStatus | `0xC0000234` | conta bloqueada |
| LogonType | `3` / `10` | rede / RDP. RDP vindo da internet = serviço exposto |

**3. Teve sucesso?** Procure 4624 (ou `Accepted`) **do mesmo IP, depois das falhas**. Se teve, o caso vira [conta comprometida](03-conta-comprometida-m365.md): investigue o que a conta fez depois.

**4. Escopo:** a mesma origem tentou outros servidores ou serviços? Outras origens com o mesmo padrão?

```kql
SecurityEvent
| where IpAddress == "203.0.113.88" and EventID in (4624, 4625, 4740)
| summarize falhas = countif(EventID == 4625), sucessos = countif(EventID == 4624),
            contas = dcount(TargetUserName) by Computer, bin(TimeGenerated, 15m)
```

```spl
index=wineventlog (EventCode=4625 OR EventCode=4624) src_ip="203.0.113.88"
| stats count(eval(EventCode=4625)) as falhas count(eval(EventCode=4624)) as sucessos dc(user) as contas by host
```

**5. Hipóteses benignas para descartar:**
- usuário que esqueceu a senha ou está com o Caps Lock ligado (poucas falhas, ritmo humano, logon local, horário de trabalho);
- IP de VPN/NAT, por onde passam muitos usuários (erros espalhados ao longo do dia, não em rajada);
- serviço ou script com a senha antiga (intervalo fixo, sempre a mesma conta).

## Com o notebook
Use o [notebook de autenticação](../notebooks/triagem_autenticacao.ipynb). No ticket, confira:
- **Título:** Brute Force ou Password Spraying, com ou sem "Conta Comprometida";
- **"O que o SubStatus e o LogonType mostram":** contas inexistentes, bloqueadas, RDP exposto;
- **Linha do tempo:** se aparece "LOGON COM SUCESSO", o caso é crítico;
- **Tabela resumo:** as origens benignas ajudam a separar o ruído.

## Como classificar

| Classificação | Exemplo |
|---|---|
| **TP** | IP externo testando senhas por RDP de madrugada, ritmo de 1–2 s |
| **FP** | alerta disparado por um sistema que gera 4625 sem tentativa real de login (raro; documente o porquê) |
| **Benigno-TP** | pentest autorizado ou teste de senha agendado pela TI |
| **Inconclusivo** | poucas falhas de IP interno desconhecido: identifique o host antes de concluir |

## Severidade e escalonamento
- **Média:** ataque sem sucesso.
- **Alta:** spraying em muitas contas, alvo é conta privilegiada, ou serviço exposto à internet (RDP/SSH).
- **Crítica:** houve sucesso depois das falhas.

**Escalar ao N2 quando:** houve sucesso; o serviço está exposto à internet; a conta é privilegiada; a origem é interna (máquina possivelmente comprometida).
**Ações do N2:** bloquear o IP, revisar a exposição (exigir VPN/MFA), resetar senhas das contas acertadas.

## Ticket (mínimo)
Origem (IP, externo/interno), alvo, período em BRT, número de falhas e contas, tipo (brute force ou spraying), se houve sucesso, contas bloqueadas ou inexistentes, decisão e lacunas.

## ATT&CK
T1110.001 (Password Guessing) · T1110.003 (Password Spraying) · T1078 (Valid Accounts, se houve sucesso) · T1133 (External Remote Services, se RDP/SSH exposto)

## Erros comuns
- Olhar só as falhas e não procurar o sucesso **depois** delas.
- Ligar ao ataque eventos de outro IP só porque aconteceram no mesmo horário (ex.: backup noturno).
- Confundir **bloqueada** (automático, temporário) com **desativada** (manual, permanente).
- Esquecer de converter UTC para BRT.
