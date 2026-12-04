# 01 — Phishing

## Gatilho
- Usuário reportou um e-mail suspeito (botão "Reportar phishing").
- O gateway de e-mail alertou ou colocou a mensagem em quarentena.
- Alerta de clique em URL maliciosa vindo do proxy ou do Defender.

## Primeiros 5 minutos
1. **Pegue a mensagem original** (.eml ou "mostrar original"), não um print: o print não tem cabeçalhos.
2. **Não clique em nada e não abra anexos** no seu computador.
3. Anote: remetente exibido, assunto, horário, quem reportou, links e anexos.
4. Responda rápido: **alguém interagiu?** (clicou, baixou, digitou senha). Se sim, o caso já é prioridade.

## Investigação

**1. O remetente é quem diz ser?** Leia os cabeçalhos:

| Campo | O que conferir |
|---|---|
| `From` (exibido) | o domínio é o da empresa/fornecedor de verdade? Domínio parecido (`rn` no lugar de `m`, `0` no lugar de `o`) é sinal forte |
| `Return-Path` / `envelope-from` | bate com o `From`? Divergência é sinal de falsificação |
| `Reply-To` | a resposta vai para outro endereço? Comum em fraude de pagamento |
| `Received` | leia **de baixo para cima**: o mais baixo é a origem |
| `Authentication-Results` | **SPF** (IP autorizado pelo domínio do envelope?), **DKIM** (assinatura válida para `d=`?), **DMARC** (SPF ou DKIM passou **e** está alinhado com o `From`?) |

**2. O conteúdo é suspeito?** Urgência, pagamento/boleto/nota fiscal, troca de dados bancários, pedido de senha, QR code (quishing), anexos `.zip`, `.iso`, `.img`, `.html`, `.one`, `.lnk` ou documento com macro.

**3. Links e anexos (sem abrir):**
- URL: urlscan.io, VirusTotal, URLhaus. Escreva sempre defangada: `hxxps://pagamento-boleto[.]example`.
- Anexo: consulte o **hash** (SHA-256) no VirusTotal. **Não envie o arquivo**: isso o torna público. Sandbox só com autorização.
- Reputação limpa **não** quer dizer seguro: domínio novo não tem histórico.

**4. Escopo: quem mais recebeu e quem interagiu?**

```kql
// Quem recebeu (Defender for Office 365)
EmailEvents
| where SenderFromDomain == "pagamento-boleto.example" or Subject has "Nota Fiscal 2611"
| project Timestamp, RecipientEmailAddress, SenderFromAddress, Subject, DeliveryAction

// Quem clicou
UrlClickEvents
| where Url has "pagamento-boleto.example"
| project Timestamp, AccountUpn, Url, ActionType
```

```spl
index=email sender_domain="pagamento-boleto.example" | stats count by recipient, subject
index=proxy url="*pagamento-boleto.example*" | stats count by user, src_ip, url
```

**5. Se alguém digitou a senha:** siga o [playbook 03](03-conta-comprometida-m365.md). **Se alguém executou o anexo:** siga o [playbook 04](04-processo-suspeito.md).

## Com o notebook
Use o [notebook de e-mail](../notebooks/triagem_email.ipynb) com o **.eml** (ou o original colado em `.txt`/`.docx`). Dá para subir **vários e-mails de uma vez** (útil em campanha). No ticket, confira:
- **Cabeçalhos e autenticação:** From, Return-Path, Reply-To, SPF/DKIM/DMARC;
- **Caminho:** o primeiro `Received` (o mais perto da origem) e o IP de envio;
- **Links ⚠️:** texto exibido diferente do destino, IP, encurtador, login fora de domínio confiável;
- **Anexos ⚠️:** extensão dupla, executável, macro, `.zip` com executável dentro, com o **SHA256** para consultar (nunca envie o arquivo);
- **Enriquecimento** e **Escopo:** a tabela de IOCs pronta e as 3 perguntas que só você responde (quem recebeu, quem clicou, quem digitou a senha).

O notebook **não abre links nem anexos**. Configure `DOMINIOS_EMPRESA` e `DOMINIOS_CONFIAVEIS` (fornecedores reais) no topo para detectar domínios que os imitam. Se alguém digitou a senha, o [notebook de autenticação](../notebooks/triagem_autenticacao.ipynb) ajuda no passo 5.

## Como classificar

| Classificação | Exemplo |
|---|---|
| **TP** | SPF/DMARC falham, domínio parecido com o de um fornecedor, link para página de login falsa |
| **FP** | newsletter legítima marcada pelo filtro por causa de uma palavra |
| **Benigno-TP** | simulação de phishing da própria empresa (confirme com a equipe responsável) |
| **Inconclusivo** | e-mail estranho de fornecedor real, sem link nem anexo: confirme com o fornecedor por telefone |

## Severidade e escalonamento
- **Baixa:** recebido, ninguém interagiu, bloqueado.
- **Média:** entregue a várias pessoas, sem interação confirmada.
- **Alta:** alguém clicou ou baixou o anexo.
- **Crítica:** senha digitada em conta privilegiada, ou anexo executado.

**Escalar ao N2 quando:** houve clique, download ou senha digitada; o alvo é VIP, Financeiro ou admin; é uma campanha (muitos destinatários).
**Ações do N2** (o N1 só recomenda): remover o e-mail das caixas, bloquear remetente/domínio/URL, resetar senha e revogar sessões de quem digitou.

## Ticket (mínimo)
- Remetente exibido, remetente real (envelope), assunto, horário (BRT).
- Resultado de SPF, DKIM e DMARC.
- Links e anexos **defangados**, com hash e reputação.
- Quantos receberam, quem clicou, quem digitou senha.
- Classificação, severidade, decisão e o que não foi verificado.

## ATT&CK
T1566.001 (anexo) · T1566.002 (link) · T1204 (execução pelo usuário) · T1534 (phishing interno, se veio de conta da empresa)

## Erros comuns
- Analisar pelo print, sem os cabeçalhos.
- Achar que DKIM "pass" prova legitimidade: o atacante pode assinar o próprio domínio falso. O que importa é o **alinhamento** com o `From`.
- Abrir o link no próprio computador "só para ver".
- Enviar o anexo da empresa para o VirusTotal.
- Esquecer o escopo: o e-mail raramente vai para uma pessoa só.
