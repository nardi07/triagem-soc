# 06 — Conta desativada em uso

## Gatilho
- Eventos **4625** com SubStatus `0xC0000072` (conta desativada).
- Entra ID com `resultType 50057` (conta desativada).
- Alerta "Logon attempt with disabled account".

## Primeiros 5 minutos
1. **De quem é a conta?** Ex-funcionário, conta de serviço antiga, conta de teste?
2. **Desde quando está desativada?** Confira no AD ou com o RH/TI.
3. **De onde vêm as tentativas?** Um IP interno fixo ou vários IPs?
4. **Alguma tentativa deu certo?** Se houver sucesso, o caso muda completamente: escale.

## Investigação

**1. Máquina ou pessoa?**

| Sinal | Aponta para |
|---|---|
| intervalo **fixo** (a cada 30 min, toda hora) | **automação**: tarefa agendada, serviço, unidade de rede mapeada, script |
| sempre o **mesmo IP interno** | uma máquina específica com a credencial antiga salva |
| logon de **rede** (LogonType 3) | acesso a pasta ou serviço, não alguém no teclado |
| horários variados, vários IPs, IP externo | **pessoa** tentando usar a conta: suspeito |

**2. A conta desativada é a causa, não a consequência.** A falha acontece **porque** a conta já estava desativada. Não confunda com **bloqueada** (4740, `0xC0000234`), que é automática e temporária.

**3. Identifique a máquina de origem:** o que é o IP (DHCP, CMDB, inventário)? Quem usa essa máquina? Que tarefa ou serviço roda lá com aquela conta?

```kql
SecurityEvent
| where EventID == 4625 and SubStatus =~ "0xC0000072"
| summarize tentativas = count(), primeira = min(TimeGenerated), ultima = max(TimeGenerated)
            by TargetUserName, IpAddress, Computer
```

```spl
index=wineventlog EventCode=4625 Sub_Status="0xC0000072"
| stats count min(_time) as primeira max(_time) as ultima by user src_ip host
```

## Com o notebook
Use o [notebook de autenticação](../notebooks/triagem_autenticacao.ipynb). Ele marca o caso como **"Conta desativada em uso" · Inconclusivo** e mostra:
- **"Contas DESATIVADAS usadas":** quais contas;
- **"Intervalo quase fixo de ~N min":** quando as tentativas têm cara de automação;
- **Decisão:** chamado para o TI, com os critérios para reabrir e escalar.

O notebook **não fecha o caso como benigno**, mesmo com poucas falhas: é de propósito.

## Como classificar

| Classificação | Exemplo |
|---|---|
| **Inconclusivo (padrão)** | tentativas a cada 30 min, mesmo IP interno, conta de ex-funcionário: provável automação esquecida, mas precisa confirmar |
| **Benigno-TP** | a TI confirmou: era uma unidade mapeada no computador antigo do ex-funcionário, já removida |
| **TP** | tentativas de vários IPs, horários aleatórios, ou vindas da internet: alguém tentando usar a conta |

## Severidade e escalonamento
- **Baixa:** automação provável, nenhum sucesso.
- **Alta:** sinais de pessoa (IPs variados, IP externo) ou conta de administrador.
- **Crítica:** qualquer **sucesso** com a conta (alguém reativou?).

**Não escalar ao N2** no caso padrão: abra um **chamado de baixa prioridade para o TI** identificar a máquina e remover a credencial antiga.
**Escalar ao N2 se:** houver sucesso, tentativas de outras origens ou mudança no padrão.

## Ticket (mínimo)
Conta e dono anterior, data da desativação, IP e máquina de origem, número de tentativas, intervalo entre elas, hipótese (automação x pessoa), pedido ao TI e critérios para reabrir.

## ATT&CK
Normalmente nenhuma técnica de ataque (é configuração esquecida). Se for uma pessoa: T1078 (Valid Accounts).

## Erros comuns
- Fechar como benigno "porque são poucas falhas".
- Confundir conta desativada com conta bloqueada.
- Não pedir à TI para remover a credencial antiga: o alerta volta todo dia.
- Esquecer que uma credencial antiga esquecida numa máquina também pode ser roubada.
