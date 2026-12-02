# Tickets de exemplo (N1)

Um ticket N1 para cada caso de demonstração, mostrando o caminho completo: **o log entra, o notebook aponta e o analista confere, documenta e decide.** Estes tickets foram escritos à mão, como referência; compare com os que os notebooks geram em [`exemplos_saida/`](../exemplos_saida).

Todos os dados são fictícios. Horários em Brasília (UTC-3). IOCs escritos com `[.]` para evitar cliques acidentais.

Estrutura usada em todos os tickets:

| Campo | Para que serve |
|---|---|
| Resumo | o que aconteceu, em 2 ou 3 linhas |
| Evidências | os fatos do log, com horário, evento e código |
| Análise | o que as evidências sugerem e por quê (inferência separada de fato) |
| Atividade descartada | o que foi visto e não faz parte do caso |
| Decisão | escalar ou não, e o motivo |
| Lacunas | o que não foi verificado |
| IOCs | indicadores prontos para copiar |

---

## Ticket 1 — Brute force via RDP sem sucesso

**Arquivo:** `logs_teste/autenticacao/teste_autenticacao_1_madrugada.csv`

```
TÍTULO:         Brute force via RDP contra SRV-RDP01 a partir de IP externo (sem sucesso)
ALERTA:         [MÉDIA] Multiple Failed Logons | SRV-RDP01 | suporte.ti | 19/11/2026 01:12
SEVERIDADE:     Média
CLASSIFICAÇÃO:  True positive (tentativa sem sucesso)
ATT&CK:         T1110.001 Password Guessing · T1133 External Remote Services
STATUS:         Escalado ao N2

RESUMO
Em 19/11/2026, das 01:12:03 às 01:13:44, o IP externo 203[.]0[.]113[.]88 fez 11
tentativas de logon por RDP (LogonType 10) no SRV-RDP01: 8 na conta suporte.ti,
que foi bloqueada, e 3 na lucia.martins. Nenhum logon com sucesso desse IP.

EVIDÊNCIAS
- 01:12:03-01:12:11  6x 4625 suporte.ti   SubStatus 0xC000006A (senha errada)
- 01:12:12           1x 4740 suporte.ti   no SRV-DC01 (conta bloqueada)
- 01:12:14-01:12:16  2x 4625 suporte.ti   SubStatus 0xC0000234 (conta bloqueada)
- 01:13:40-01:13:44  3x 4625 lucia.martins SubStatus 0xC000006A (senha errada)
- Nenhum 4624 com origem 203[.]0[.]113[.]88 no período

ANÁLISE
- Muitas senhas contra a mesma conta, com 1-2 s entre tentativas: brute force
  feito por ferramenta automatizada.
- Madrugada, fora do expediente (8h-18h), em conta de suporte (provável alvo
  privilegiado).
- Um IP da internet chegou à tela de logon do RDP: a porta 3389 do SRV-RDP01
  parece acessível sem VPN.

ATIVIDADE DESCARTADA NO MESMO PERÍODO
- 02:00:02  svc_backup 4624 no SRV-FILE01 a partir de 10.30.1.5: backup noturno,
  sem relação (outro IP, outro servidor, LogonType 3, sem falhas).
- 08:02-08:03  marina.dias 4624 (WKS-021 e SRV-FILE01): início de expediente.
- 08:15  rafael.souza: 2 falhas e sucesso, logon local (LogonType 2): usuário
  legítimo errando a senha.

DECISÃO: ESCALADO AO N2
Motivo: não houve sucesso, mas o RDP está exposto à internet e uma conta de
suporte foi alvo de ataque automatizado. Sugestões para avaliação do N2/N3
(não executadas pelo N1):
- bloquear 203[.]0[.]113[.]88 no firewall;
- revisar a exposição da porta 3389 (exigir VPN e/ou MFA);
- confirmar que não houve sucesso em outros serviços;
- avisar os donos das contas suporte.ti e lucia.martins.

LACUNAS
Analisado só o log de segurança do Windows de 19/11 entre 01:00 e 09:30.
Não verificados: firewall, VPN, outros servidores, reputação do IP e o que
aconteceu depois do desbloqueio automático da suporte.ti.

IOCs
203[.]0[.]113[.]88
```

---

## Ticket 2 — Password spraying com sucesso (conta comprometida)

**Arquivo:** `logs_teste/autenticacao/teste_autenticacao_2_fernanda.csv`

```
TÍTULO:         Password spraying interno com logon bem-sucedido na conta fernanda.lima
ALERTA:         [ALTA] Multiple accounts failed logon from single source | 10.20.8.112 | 20/11/2026 02:41
SEVERIDADE:     Alta
CLASSIFICAÇÃO:  True positive (conta comprometida)
ATT&CK:         T1110.003 Password Spraying · T1078 Valid Accounts
STATUS:         Escalado ao N2 (imediato)

RESUMO
Em 20/11/2026, das 02:41:02 às 02:43:06, o IP interno 10.20.8.112 testou senhas
em 7 contas, em duas rodadas, por logon de rede (LogonType 3). Na segunda rodada
conseguiu entrar com a conta fernanda.lima. A conta deve ser tratada como
comprometida, e o host 10.20.8.112 como possivelmente comprometido.

EVIDÊNCIAS
Rodada 1 (02:41:02-02:41:29), uma tentativa por conta, ~5 s entre elas:
- 4625 ana.costa, carlos.mendes, joao.pereira, marcos.alves, fernanda.lima
  SubStatus 0xC000006A (senha errada)
- 4625 admin, backup   SubStatus 0xC0000064 (usuário não existe)
Rodada 2 (02:42:51-02:43:06):
- 4625 ana.costa, carlos.mendes, marcos.alves   SubStatus 0xC000006A
- 02:43:06  4624 fernanda.lima   Status 0x0 (logon com sucesso)

ANÁLISE
- Uma senha testada em várias contas, depois uma segunda senha na mesma lista:
  password spraying, técnica usada para não bloquear contas.
- Tentativas em admin e backup, que não existem: o atacante está chutando
  nomes comuns (enumeração).
- O 4624 vem do MESMO IP, 1 min 37 s depois da falha anterior na mesma conta:
  o atacante acertou a senha da fernanda.lima.
- A origem é interna: o atacante provavelmente já está dentro da rede.
- Madrugada, fora do expediente.

DECISÃO: ESCALADO AO N2 IMEDIATAMENTE
Motivo: conta comprometida a partir de um host interno. Sugestões para
avaliação do N2/N3 (não executadas pelo N1):
- resetar a senha da fernanda.lima e encerrar as sessões ativas dela;
- investigar e, se confirmado, isolar o host 10.20.8.112;
- verificar o que a fernanda.lima acessou depois das 02:43:06;
- revisar a senha das outras 4 contas existentes que foram alvo.

LACUNAS
Não verificados: qual host é o 10.20.8.112 e quem o usa, atividade da
fernanda.lima após o logon (novos logons, processos, acessos a arquivos),
outras origens com o mesmo padrão e período anterior a 02:41.

IOCs
10.20.8.112 (host interno de origem)
fernanda.lima (conta comprometida)
```

---

## Ticket 3 — Conta desativada em uso

**Arquivo:** `logs_teste/autenticacao/teste_autenticacao_1_madrugada.csv` (linhas do paulo.ribeiro)

```
TÍTULO:         Tentativas periódicas com a conta desativada paulo.ribeiro no SRV-FILE01
ALERTA:         [BAIXA] Logon attempt with disabled account | paulo.ribeiro | 19/11/2026 08:20
SEVERIDADE:     Baixa
CLASSIFICAÇÃO:  Inconclusivo (provável automação esquecida)
ATT&CK:         -
STATUS:         Encaminhado ao TI (chamado de baixa prioridade); não escalado ao N2

RESUMO
Em 19/11/2026, das 08:20:33 às 09:20:33, o host interno 10.30.9.40 tentou
autenticar no SRV-FILE01 com a conta paulo.ribeiro, de um ex-funcionário
desligado há duas semanas. A conta está desativada e todas as tentativas
falharam. As tentativas ocorrem a cada 30 minutos exatos.

EVIDÊNCIAS
- 08:20:33  4625 paulo.ribeiro  10.30.9.40 → SRV-FILE01  LogonType 3  SubStatus 0xC0000072
- 08:50:33  4625 (idem)
- 09:20:33  4625 (idem)
- SubStatus 0xC0000072 = conta desativada
- Intervalo de exatamente 30 minutos entre as tentativas
- Nenhum 4624 com essa conta

ANÁLISE
- A conta já estava desativada antes das tentativas: a desativação é a causa
  da falha, não a consequência.
- Intervalo fixo, mesma origem e logon de rede: comportamento de máquina, não
  de pessoa. Hipótese mais provável: tarefa agendada, serviço ou unidade de rede
  mapeada que ainda guarda a credencial antiga do Paulo.
- Hipótese menos provável: alguém tentando usar a credencial do ex-funcionário.
  Ela perde força pela regularidade e por não haver outras contas nem variação.

DECISÃO: NÃO ESCALADO AO N2 · CHAMADO PARA O TI
Motivo: não há sinal de ataque nem de acesso. O caso não pode ser fechado como
benigno, porque é preciso confirmar a origem e remover a credencial.
Pedido ao TI:
- identificar o host 10.30.9.40 e o processo que usa a conta paulo.ribeiro;
- remover a tarefa, serviço ou unidade mapeada com a credencial antiga;
- incluir essa verificação no processo de desligamento de funcionários.
Reabrir e escalar ao N2 se surgir qualquer 4624 com essa conta, tentativas de
outra origem ou mudança no padrão.

LACUNAS
Não verificados: identidade do host 10.30.9.40, processo de origem (exigiria
log do próprio host, como 4688 ou Sysmon) e período anterior a 08:20.

IOCs
Nenhum (atividade interna, provavelmente legítima)
```

---

## Boas práticas que estes tickets seguem

- **Fato separado de inferência:** as evidências mostram o que está no log; a análise diz o que isso sugere.
- **Horários convertidos** para o fuso da empresa e informados no ticket.
- **Atividade descartada documentada**, para o N2 saber que foi olhada e não precisar refazer.
- **Ações de contenção como sugestão:** bloquear IP, resetar senha e isolar host são decisões do N2/N3, não do N1.
- **Lacunas explícitas:** o que não foi verificado fica escrito.
- **IOCs "defangados"** (`[.]`) para ninguém clicar por engano.
