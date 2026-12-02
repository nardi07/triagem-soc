# Classificador de logons do Windows para triagem de SOC

Ferramenta em Python que lê eventos de logon do Windows (4624, 4625 e 4740) em CSV, agrupa a atividade por IP de origem e classifica cada grupo: **brute force**, **password spraying**, **ataque com sucesso**, **conta desativada em uso** ou **benigno**.

Feita para ajudar o analista N1 na triagem de alertas de "muitas falhas de logon": em vez de ler dezenas de linhas soltas, ele vê em segundos quem atacou, quais contas, se alguém conseguiu entrar e qual a severidade.

> ⚠️ Projeto educacional. A classificação é heurística e não substitui a análise de um analista nem o procedimento da empresa. Todos os dados deste repositório são fictícios.

## Antes e depois

**Entrada:** 11 linhas de log como estas:

```
TimeCreated,EventID,TargetUserName,IpAddress,WorkstationName,LogonType,Status,SubStatus,Reserved
2026-11-20T05:41:02Z,4625,ana.costa,10.20.8.112,-,3,0xC000006D,0xC000006A,-
2026-11-20T05:41:07Z,4625,carlos.mendes,10.20.8.112,-,3,0xC000006D,0xC000006A,-
2026-11-20T05:41:11Z,4625,admin,10.20.8.112,-,3,0xC000006D,0xC0000064,-
...
2026-11-20T05:43:06Z,4624,fernanda.lima,10.20.8.112,-,3,0x0,0x0,-
```

**Saída:**

```
[ALTA] 10.20.8.112 (interno) · Password spraying (com sucesso) · TP
    10 falha(s), 1 sucesso(s), 7 conta(s) com falha · 20/11/2026 02:41:02 → 20/11/2026 02:43:06
    contas comprometidas: fernanda.lima
    obs: logon com sucesso do mesmo IP após as falhas: tratar a(s) conta(s) como comprometida(s) e escalar; tentou 2 conta(s) inexistente(s): enumeração de usuários
```

## Como usar

Requer Python 3.9 ou superior. O classificador usa só a biblioteca padrão.

```bash
git clone https://github.com/nardi07/classificador-logon.git
cd classificador-logon

# rodar com os exemplos
python classificador.py exemplos/*.csv

# salvar em planilha (precisa de: pip install openpyxl)
python classificador.py exemplos/*.csv -o resultado.xlsx

# trocar usuários e IPs internos por placeholders antes de compartilhar
python classificador.py exemplos/*.csv --anonimizar -o resultado.csv
```

| Opção | O que faz |
|---|---|
| `-o arquivo.csv` / `-o arquivo.xlsx` | salva o resultado (o .xlsx sai colorido por severidade) |
| `--anonimizar` | troca usuários por `USER001...` e IPs internos por `10.99.x.y`, mantendo os IPs externos |
| `--fuso -3` | fuso para exibir os horários (padrão: Brasília, UTC-3) |

### Formato de entrada

CSV com cabeçalho. A ordem das colunas não importa, e vários nomes são aceitos para a mesma coluna:

| Campo | Nomes aceitos | Obrigatório |
|---|---|---|
| Horário (UTC) | `TimeCreated`, `TimeGenerated`, `_time`, `Time` | sim |
| Evento | `EventID`, `EventCode` | sim |
| Conta | `TargetUserName`, `User`, `Account` | sim |
| IP de origem | `IpAddress`, `src_ip`, `SourceIP` | não |
| Host de destino | `Computer`, `host`, `DeviceName` | não |
| Tipo de logon | `LogonType`, `Logon_Type` | não |
| Status / SubStatus | `Status`, `SubStatus`, `Sub_Status` | não |

## Como a classificação funciona

1. **Agrupa por IP de origem.** Eventos de IPs diferentes nunca são misturados.
2. **Associa os bloqueios (4740) à conta atacada.** O 4740 não tem IP, então ele é ligado ao grupo que teve falhas nessa conta até 5 minutos antes ou depois.
3. **Aplica as regras** dentro de uma janela de 10 minutos:

| Regra | Condição | Resultado | ATT&CK |
|---|---|---|---|
| Brute force | 5+ falhas na **mesma** conta | TP provável · Média | T1110.001 |
| Password spraying | falhas em 5+ contas **diferentes** | TP provável · Média | T1110.003 |
| Ataque com sucesso | uma das regras acima + 4624 do mesmo IP depois da primeira falha | TP · **Alta** | + T1078 |
| RDP exposto | ataque de IP externo com LogonType 10 | observação | + T1133 |
| Enumeração | falhas com SubStatus `0xC0000064` (usuário não existe) | observação | – |
| Conta desativada em uso | falhas com SubStatus `0xC0000072` | Inconclusivo · Baixa | – |
| Automação | conta desativada com tentativas em intervalo regular (desvio < 10%) | observação | – |
| Benigno | nada acima | Benigno · Baixa | – |

Os limiares ficam no topo do `classificador.py` e podem ser ajustados para o ambiente.

## Casos de demonstração

Os três arquivos em `exemplos/` cobrem situações diferentes. A saída de todos juntos está em `saida_esperada/`, e o detalhamento de cada caso em [`docs/casos-de-demonstracao.md`](docs/casos-de-demonstracao.md).

| Arquivo | Cenário | Classificação |
|---|---|---|
| `madrugada_no_servidor.csv` | brute force via RDP de um IP externo, sem sucesso, misturado com atividade normal (backup, usuários chegando, um usuário errando a senha) | ataque: TP provável · Média; o resto: Benigno |
| `caso_fernanda.csv` | password spraying interno em duas rodadas, com sucesso na conta `fernanda.lima` | TP · Alta |
| `conta_desativada.csv` | conta desativada de ex-funcionário usada a cada 30 minutos | Inconclusivo · Baixa (provável automação esquecida) |

## Do resultado ao ticket

O classificador aponta; quem decide é o analista. Em [`docs/tickets-exemplo.md`](docs/tickets-exemplo.md) há um ticket N1 completo para cada caso, com resumo, evidências, análise, atividade descartada, decisão de escalonamento, lacunas e IOCs:

| Caso | Decisão do N1 |
|---|---|
| Brute force via RDP sem sucesso | escalado ao N2: RDP exposto à internet |
| Password spraying com sucesso | escalado ao N2 imediatamente: conta comprometida |
| Conta desativada em uso | chamado de baixa prioridade para o TI remover a credencial antiga |

## Testes

```bash
pip install pytest
pytest -q
```

Os testes verificam, entre outros pontos, que:

- o backup noturno não é ligado ao ataque, mesmo acontecendo de madrugada;
- um usuário que errou a senha duas vezes e entrou não é marcado como conta comprometida;
- o evento 4740 não vira um grupo "sem IP" e continua associado à conta depois da anonimização;
- a conta desativada em uso não é classificada como benigna.

## Limitações

- **Uma fonte só.** Analisa apenas eventos de logon do Windows. Não cruza com firewall, VPN, EDR ou proxy.
- **Agrupa por IP.** Um ataque distribuído, vindo de muitos IPs com poucas tentativas cada, não é detectado como um só ataque.
- **Sem baseline.** Não sabe o que é normal no ambiente (horários, contas de serviço, IPs de VPN). Por isso não usa o horário para classificar.
- **LogonType do RDP.** Com NLA ativada, falhas de RDP costumam aparecer como LogonType 3, e a observação "RDP exposto" pode não aparecer.
- **Contas privilegiadas.** Não sabe quais contas são administrativas para aumentar a severidade.

## Aviso sobre dados

Nunca suba logs reais para este repositório, nem anonimizados. Os exemplos usam apenas IPs de documentação (RFC 5737), redes privadas e nomes inventados.

## Licença

MIT. Veja [LICENSE](LICENSE).
