# 04 — Processo suspeito no Windows

## Gatilho
- EDR/Sysmon alerta: "Office abriu PowerShell", "comando codificado", "LOLBin baixando arquivo".
- Antivírus detectou e bloqueou (ou não) um executável.
- Veio do [playbook 01](01-phishing.md): alguém abriu o anexo.

## Primeiros 5 minutos
1. **Qual host e qual usuário?** Estação comum, servidor ou máquina de administrador?
2. **Qual processo e quem é o pai?** A relação pai → filho é a pista mais forte.
3. **O AV/EDR bloqueou ou o processo rodou?** Execução confirmada muda tudo.
4. **Tem comando codificado (`-enc`)?** Decodifique antes de concluir.

## Investigação

**1. A relação pai → filho é normal?**

| Pai → filho | O que pensar |
|---|---|
| `WINWORD.EXE` / `EXCEL.EXE` → `powershell.exe` / `cmd.exe` | **muito suspeito**: macro maliciosa |
| `explorer.exe` → `programa.exe` | usuário abriu algo: de onde (Downloads, Temp)? |
| navegador → `.exe` em `Downloads` | download executado: o nome engana? (`fatura.pdf.exe`, "update") |
| `services.exe` → `svchost.exe` em `System32` | normal |
| `svchost.exe` **fora** de `System32` | **suspeito**: nome de sistema em pasta errada |

**2. O que o comando faz?**
- PowerShell `-enc` / `-EncodedCommand`: decodifique o Base64 (UTF-16LE) no CyberChef.
- Sinais: `-nop`, `-w hidden`, `IEX`, `DownloadString`, `Invoke-WebRequest`.
- LOLBins (ferramentas do próprio Windows usadas para atacar): `certutil -urlcache`, `bitsadmin`, `mshta`, `regsvr32 /i:http`, `rundll32`.
- Pós-exploração: `whoami`, `net group "domain admins"`, `nltest` (reconhecimento); `vssadmin delete shadows` (preparação de ransomware); mimikatz, dump do LSASS (roubo de credenciais); `schtasks /create`, chave `Run` (persistência).

**3. O que aconteceu depois?** Conexões de rede (Sysmon 3), arquivos criados (Sysmon 11), registro alterado (Sysmon 13), outros processos do mesmo usuário.

**4. Escopo:** o mesmo hash, URL ou comando aparece em outras máquinas?

```kql
DeviceProcessEvents
| where DeviceName == "HOST-B"
| where InitiatingProcessFileName in~ ("winword.exe", "excel.exe") and FileName in~ ("powershell.exe", "cmd.exe")
| project Timestamp, AccountName, InitiatingProcessFileName, FileName, ProcessCommandLine

DeviceProcessEvents
| where SHA256 == "<hash>" or ProcessCommandLine has "203.0.113.50"
| summarize count() by DeviceName
```

```spl
index=sysmon EventCode=1 host="HOST-B" (ParentImage="*\\WINWORD.EXE" OR ParentImage="*\\EXCEL.EXE")
| table _time host User ParentImage Image CommandLine
```

## Com o notebook
Use o [notebook de processos](../notebooks/triagem_processos.ipynb) com o export do Sysmon (evento 1), 4688 ou do EDR. No ticket, confira:
- **Árvore de processos:** quem abriu quem;
- **"PowerShell decodificado":** o comando escondido no `-enc`;
- **Evidências:** cada regra mostra o fato, por que preocupa e a hipótese benigna;
- **Pontuação por host:** o host com maior pontuação vem primeiro.

## Como classificar

| Classificação | Exemplo |
|---|---|
| **TP** | Word → PowerShell oculto com `-enc` baixando script de um IP externo |
| **FP** | regra de "PowerShell codificado" disparada por um script de inventário legítimo da TI que usa `-enc` (confirme com a TI e documente) |
| **Benigno-TP** | administrador rodando `net group "domain admins"` durante uma auditoria agendada |
| **Inconclusivo** | executável desconhecido em AppData sem reputação: pedir análise ao N2 |

## Severidade e escalonamento
- **Média:** atividade suspeita bloqueada pelo AV/EDR, sem execução.
- **Alta:** execução confirmada numa estação comum.
- **Crítica:** roubo de credenciais, apagamento de backups, persistência ou servidor/máquina de admin envolvido.

**Escalar ao N2 quando:** houve execução; aparece reconhecimento, credenciais, backups ou persistência; mais de um host.
**Ações do N2:** isolar o host, coletar evidências, bloquear hash/URL/IP, resetar as credenciais usadas na máquina.

## Ticket (mínimo)
Host, usuário, linha do tempo em BRT, árvore pai → filho, comando completo (e decodificado), hash e URLs defangados, se foi bloqueado ou executado, outros hosts afetados, decisão e lacunas (rede, arquivos, registro).

## ATT&CK
T1204.002 (arquivo malicioso) · T1059.001 (PowerShell) · T1027 (ofuscação) · T1105 (download de ferramenta) · T1218 (LOLBins) · T1003.001 (LSASS) · T1490 (inibir recuperação) · T1053.005 (tarefa agendada) · T1087/T1082 (reconhecimento)

## Erros comuns
- Concluir sem decodificar o `-enc`.
- Ignorar o processo pai.
- Achar que um binário assinado pela Microsoft é seguro: LOLBins são justamente isso.
- Esquecer de procurar o mesmo IOC em outros hosts.
- Isolar a máquina por conta própria: no N1, você **recomenda** a contenção e escala.
