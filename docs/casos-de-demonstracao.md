# Casos de demonstração

Três conjuntos de logs do Windows (Security), todos **fictícios**: IPs de documentação (RFC 5737), redes privadas e usuários inventados. Horários em UTC; o horário de Brasília é UTC-3.

| Arquivo | Cenário | O que demonstra |
|---|---|---|
| `exemplos/madrugada_no_servidor.csv` | Brute force externo via RDP, **sem sucesso**, misturado com atividade normal | separar ataque de ruído |
| `exemplos/caso_fernanda.csv` | Password spraying interno, **com sucesso** | detectar conta comprometida |
| `exemplos/conta_desativada.csv` | Conta desativada de ex-funcionário sendo usada a cada 30 min | não fechar como benigno o que tem poucas falhas |

## Códigos usados

| Código | Significado |
|---|---|
| 4624 | logon com sucesso (Status `0x0`) |
| 4625 | falha de logon |
| 4740 | conta bloqueada (registrado no controlador de domínio) |
| LogonType 2 / 3 / 10 | local / rede / RDP |
| SubStatus `0xC000006A` | senha errada |
| SubStatus `0xC0000064` | usuário não existe |
| SubStatus `0xC0000234` | conta bloqueada |
| SubStatus `0xC0000072` | conta desativada |

---

## Caso 1 — Madrugada no servidor (brute force sem sucesso)

**Cenário:** um IP externo tenta várias senhas por RDP na conta `suporte.ti` até ela ser bloqueada e depois tenta a `lucia.martins`. No mesmo período há atividade legítima: backup noturno, usuários chegando ao trabalho e um usuário errando a senha.

**Saída esperada:**

| IP | Contas | Falhas | Sucessos | Tipo | Classificação | Severidade |
|---|---|---|---|---|---|---|
| 203.0.113.88 | suporte.ti, lucia.martins | 11 | 0 | Brute force (sem sucesso) | TP provável | Média |
| 10.30.1.5 | svc_backup | 0 | 1 | Nenhum | Benigno | Baixa |
| 10.30.2.15 | marina.dias | 0 | 2 | Nenhum | Benigno | Baixa |
| 10.30.4.21 | rafael.souza | 2 | 1 | Nenhum | Benigno | Baixa |

**Pontos que o classificador trata:**

- O evento 4740 (conta bloqueada) não tem IP de origem. Ele não vira uma linha "sem IP": é associado à conta atacada e aparece em `Contas_Bloqueadas` do grupo 203.0.113.88.
- O logon do `svc_backup` às 05:00Z **não** pode ser ligado ao ataque: o IP, o servidor, o LogonType e a conta são diferentes.
- As 2 falhas do `rafael.souza` seguidas de sucesso são de um usuário legítimo: LogonType 2, ritmo humano (~20 s), horário de expediente. Não deve ser classificado como "ataque com sucesso".
- ATT&CK: T1110.001 (Password Guessing) e T1133 (External Remote Services).

---

## Caso 2 — Fernanda (password spraying com sucesso)

**Cenário:** um IP interno testa uma senha em 7 contas (2 delas inexistentes), volta ao início da lista com uma segunda senha e consegue entrar na `fernanda.lima`.

> Este arquivo tem um formato de colunas diferente (sem `Computer`, com `WorkstationName` e um campo extra vazio). É de propósito: serve para mostrar que o classificador lida com variações de cabeçalho.

**Saída esperada:**

| IP | Contas com falha | Falhas | Sucessos | Contas comprometidas | Tipo | Classificação | Severidade |
|---|---|---|---|---|---|---|---|
| 10.20.8.112 | 7 | 10 | 1 | fernanda.lima | Password spraying (com sucesso) | TP | **Alta** |

**Pontos que o classificador trata:**

- É spraying, e não brute force: muitas contas, uma tentativa por conta em cada rodada.
- `admin` e `backup` aparecem com `0xC0000064` (usuário não existe): o atacante está chutando nomes.
- O 4624 da `fernanda.lima` às 05:43:06Z vem **do mesmo IP** depois de 10 falhas: a conta deve ser tratada como comprometida.
- ATT&CK: T1110.003 (Password Spraying) e T1078 (Valid Accounts).

---

## Caso 3 — Conta desativada em uso

**Cenário:** o funcionário Paulo Ribeiro foi desligado e a conta dele, desativada. Algo no host 10.30.9.40 continua tentando autenticar com ela a cada 30 minutos exatos.

**Saída esperada:**

| IP | Contas | Falhas | Sucessos | Tipo | Classificação | Severidade |
|---|---|---|---|---|---|---|
| 10.30.9.40 | paulo.ribeiro | 3 | 0 | Conta desativada em uso | Inconclusivo | Baixa |

Observação gerada: conta desativada `paulo.ribeiro`, confirmar a origem com o TI; intervalo regular de ~30 min, provável tarefa agendada, serviço ou unidade mapeada com credencial antiga.

**Por que não é "benigno":** só há 3 falhas, abaixo de qualquer limiar de ataque. Mesmo assim, a conta é de um ex-funcionário e está sendo usada num intervalo fixo. Uma regra baseada só em contagem fecharia o caso; o classificador trata qualquer `0xC0000072` como algo a confirmar e mede a regularidade do intervalo.

**Ação do N1:** abrir chamado de baixa prioridade para o TI identificar o host 10.30.9.40 e remover a credencial antiga.

---

## Aviso

Projeto educacional. A classificação é heurística e não substitui a análise de um analista nem o procedimento interno da empresa. Nunca use logs reais de produção neste repositório.
