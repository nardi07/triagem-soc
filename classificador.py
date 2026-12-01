#!/usr/bin/env python3
"""
Classificador de logons do Windows (Security) para triagem de SOC.

Lê um ou mais CSVs com eventos 4624 (sucesso), 4625 (falha) e 4740 (conta
bloqueada), agrupa a atividade por IP de origem e classifica cada grupo:

  - Brute force ............ muitas senhas contra a mesma conta
  - Password spraying ...... poucas senhas contra muitas contas
  - Ataque com sucesso ..... ataque seguido de 4624 do mesmo IP
  - Conta desativada em uso  4625 com SubStatus 0xC0000072
  - Benigno ................ abaixo dos limiares

Projeto educacional: a classificação é heurística e não substitui a análise
de um analista nem o procedimento interno da empresa.
"""
from __future__ import annotations

import argparse
import csv
import ipaddress
import statistics
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

# ---------------------------------------------------------------- limiares
JANELA = timedelta(minutes=10)      # janela para contar tentativas
LIMIAR_BRUTE_FORCE = 5              # falhas na MESMA conta dentro da janela
LIMIAR_SPRAYING = 5                 # contas DIFERENTES com falha dentro da janela
TOLERANCIA_INTERVALO = 0.10         # desvio <10% da média = intervalo regular
JANELA_BLOQUEIO = timedelta(minutes=5)  # associa um 4740 às falhas próximas

# ---------------------------------------------------------------- códigos
SUBSTATUS = {
    "0XC000006A": "senha errada",
    "0XC0000064": "usuário não existe",
    "0XC0000234": "conta bloqueada",
    "0XC0000072": "conta desativada",
    "0XC000006F": "fora do horário permitido",
    "0XC0000070": "estação não permitida",
    "0XC0000071": "senha expirada",
    "0XC0000193": "conta expirada",
    "0XC0000224": "troca de senha obrigatória",
}
LOGON_TYPES = {"2": "local", "3": "rede", "4": "batch", "5": "serviço",
               "7": "desbloqueio", "8": "rede (texto claro)",
               "10": "RDP", "11": "cache"}

REDES_INTERNAS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "127.0.0.0/8", "169.254.0.0/16", "fc00::/7", "fe80::/10", "::1/128")]

# nomes de coluna aceitos (minúsculas) -> nome interno
ALIASES = {
    "time": ["timecreated", "timegenerated", "time", "_time", "timestamp", "date"],
    "event_id": ["eventid", "eventcode", "event_id", "id"],
    "computer": ["computer", "host", "computername", "devicename", "hostname"],
    "user": ["targetusername", "user", "account", "username", "target_user_name"],
    "ip": ["ipaddress", "src_ip", "sourceip", "source_ip", "ip", "src"],
    "logon_type": ["logontype", "logon_type"],
    "status": ["status"],
    "substatus": ["substatus", "sub_status"],
}


# ---------------------------------------------------------------- modelos
@dataclass
class Evento:
    time: datetime
    event_id: str
    computer: str
    user: str
    ip: str
    logon_type: str
    status: str
    substatus: str
    origem: str  # arquivo de onde veio


@dataclass
class Grupo:
    ip: str
    eventos: list[Evento] = field(default_factory=list)
    contas_bloqueadas: set[str] = field(default_factory=set)


# ---------------------------------------------------------------- leitura
def _parse_time(valor: str) -> datetime:
    valor = valor.strip()
    for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S.%fZ",
                "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(valor, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    dt = datetime.fromisoformat(valor.replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _mapear_colunas(cabecalho: list[str]) -> dict[str, int]:
    normal = [c.strip().lower() for c in cabecalho]
    mapa = {}
    for interno, nomes in ALIASES.items():
        for nome in nomes:
            if nome in normal:
                mapa[interno] = normal.index(nome)
                break
    faltando = {"time", "event_id", "user"} - mapa.keys()
    if faltando:
        raise ValueError(f"colunas obrigatórias ausentes: {', '.join(sorted(faltando))}")
    return mapa


def ler_csv(caminho: str | Path) -> list[Evento]:
    caminho = Path(caminho)
    with caminho.open(newline="", encoding="utf-8-sig") as f:
        leitor = csv.reader(f)
        mapa = _mapear_colunas(next(leitor))
        eventos = []
        for n, linha in enumerate(leitor, start=2):
            if not any(c.strip() for c in linha):
                continue

            def campo(nome, padrao="-"):
                i = mapa.get(nome)
                v = linha[i].strip() if i is not None and i < len(linha) else ""
                return v or padrao

            try:
                eventos.append(Evento(
                    time=_parse_time(campo("time")),
                    event_id=campo("event_id"),
                    computer=campo("computer"),
                    user=campo("user"),
                    ip=campo("ip"),
                    logon_type=campo("logon_type"),
                    status=campo("status").upper().replace("0X", "0x"),
                    substatus=campo("substatus").upper(),
                    origem=caminho.name,
                ))
            except ValueError as e:
                print(f"aviso: {caminho.name} linha {n} ignorada ({e})", file=sys.stderr)
    return eventos


# ---------------------------------------------------------------- análise
def ip_externo(ip: str) -> bool | None:
    try:
        endereco = ipaddress.ip_address(ip)
    except ValueError:
        return None
    return not any(endereco in rede for rede in REDES_INTERNAS)


def agrupar(eventos: list[Evento]) -> list[Grupo]:
    """Agrupa por IP. Eventos 4740 (sem IP) são associados à conta atacada."""
    grupos: dict[str, Grupo] = {}
    bloqueios = []
    for ev in sorted(eventos, key=lambda e: e.time):
        if ev.event_id == "4740":
            bloqueios.append(ev)
            continue
        if ev.event_id not in ("4624", "4625"):
            continue
        grupos.setdefault(ev.ip, Grupo(ip=ev.ip)).eventos.append(ev)

    for bl in bloqueios:
        for g in grupos.values():
            if any(e.event_id == "4625" and e.user.lower() == bl.user.lower()
                   and abs(e.time - bl.time) <= JANELA_BLOQUEIO for e in g.eventos):
                g.contas_bloqueadas.add(bl.user)
    return list(grupos.values())


def _max_na_janela(tempos: list[datetime]) -> int:
    tempos = sorted(tempos)
    maior, inicio = 0, 0
    for fim, t in enumerate(tempos):
        while t - tempos[inicio] > JANELA:
            inicio += 1
        maior = max(maior, fim - inicio + 1)
    return maior


def _max_contas_na_janela(falhas: list[Evento]) -> int:
    falhas = sorted(falhas, key=lambda e: e.time)
    maior = 0
    for i, ev in enumerate(falhas):
        contas = {f.user.lower() for f in falhas[i:] if f.time - ev.time <= JANELA}
        maior = max(maior, len(contas))
    return maior


def intervalo_regular(tempos: list[datetime]) -> float | None:
    """Retorna o intervalo médio em minutos se as tentativas forem regulares."""
    if len(tempos) < 3:
        return None
    tempos = sorted(tempos)
    deltas = [(b - a).total_seconds() for a, b in zip(tempos, tempos[1:])]
    media = statistics.mean(deltas)
    if media < 60:
        return None
    if statistics.pstdev(deltas) <= media * TOLERANCIA_INTERVALO:
        return media / 60
    return None


def classificar(g: Grupo, fuso: timezone) -> dict:
    falhas = [e for e in g.eventos if e.event_id == "4625"]
    sucessos = [e for e in g.eventos if e.event_id == "4624"]
    externo = ip_externo(g.ip)

    falhas_por_conta = defaultdict(list)
    for f in falhas:
        falhas_por_conta[f.user.lower()].append(f.time)
    max_mesma_conta = max((_max_na_janela(t) for t in falhas_por_conta.values()), default=0)
    max_contas = _max_contas_na_janela(falhas)

    brute = max_mesma_conta >= LIMIAR_BRUTE_FORCE
    spray = max_contas >= LIMIAR_SPRAYING
    if brute and spray:  # decide pelo padrão dominante
        tentativas_por_conta = len(falhas) / max(len(falhas_por_conta), 1)
        brute, spray = tentativas_por_conta >= 3, tentativas_por_conta < 3

    primeira_falha = min((f.time for f in falhas), default=None)
    comprometidas = sorted({s.user for s in sucessos
                            if primeira_falha and s.time > primeira_falha})
    nao_existem = sorted({f.user for f in falhas if f.substatus == "0XC0000064"})
    desativadas = [f for f in falhas if f.substatus == "0XC0000072"]
    tipos = sorted({e.logon_type for e in g.eventos if e.logon_type != "-"},
                   key=lambda x: int(x) if x.isdigit() else 99)

    observacoes = []
    if brute or spray:
        tecnica = "Brute force" if brute else "Password spraying"
        atk = "T1110.001" if brute else "T1110.003"
        if comprometidas:
            tipo = f"{tecnica} (com sucesso)"
            classificacao, severidade = "TP", "ALTA"
            atk += ", T1078"
            observacoes.append("logon com sucesso do mesmo IP após as falhas: "
                               "tratar a(s) conta(s) como comprometida(s) e escalar")
        else:
            tipo = f"{tecnica} (sem sucesso)"
            classificacao, severidade = "TP provável", "MÉDIA"
        if externo and "10" in tipos:
            atk += ", T1133"
            observacoes.append("RDP acessível a partir da internet")
        if nao_existem:
            observacoes.append(f"tentou {len(nao_existem)} conta(s) inexistente(s): enumeração de usuários")
    elif desativadas:
        tipo, atk = "Conta desativada em uso", "-"
        classificacao, severidade = "Inconclusivo", "BAIXA"
        contas = sorted({d.user for d in desativadas})
        observacoes.append(f"conta(s) desativada(s): {', '.join(contas)}; confirmar a origem com o TI")
        regular = intervalo_regular([d.time for d in desativadas])
        if regular:
            observacoes.append(f"intervalo regular de ~{regular:.0f} min: provável tarefa "
                               "agendada, serviço ou unidade mapeada com credencial antiga")
    else:
        tipo, atk = "Nenhum", "-"
        classificacao, severidade = "Benigno (abaixo dos limiares)", "BAIXA"
        comprometidas = []

    if g.contas_bloqueadas:
        observacoes.append(f"conta(s) bloqueada(s) (4740): {', '.join(sorted(g.contas_bloqueadas))}")

    def local(dt):
        return dt.astimezone(fuso).strftime("%d/%m/%Y %H:%M:%S")

    tempos = [e.time for e in g.eventos]
    return {
        "IP": g.ip,
        "Externo": {True: "sim", False: "não (interno)", None: "?"}[externo],
        "Hosts_Destino": ", ".join(sorted({e.computer for e in g.eventos if e.computer != "-"})) or "-",
        "Logon_Types": ", ".join(f"{t} ({LOGON_TYPES.get(t, '?')})" for t in tipos) or "-",
        "Total_Eventos": len(g.eventos),
        "Falhas": len(falhas),
        "Sucessos": len(sucessos),
        "Contas_com_Falha": len(falhas_por_conta),
        "Usuarios": ", ".join(sorted({e.user for e in g.eventos})),
        "Contas_Comprometidas": ", ".join(comprometidas) or "-",
        "Contas_Bloqueadas": ", ".join(sorted(g.contas_bloqueadas)) or "-",
        "Inicio": local(min(tempos)),
        "Fim": local(max(tempos)),
        "Tipo_Ataque": tipo,
        "ATTCK": atk,
        "Classificacao": classificacao,
        "Severidade": severidade,
        "Observacoes": "; ".join(observacoes) or "-",
    }


ORDEM_SEVERIDADE = {"CRÍTICA": 0, "ALTA": 1, "MÉDIA": 2, "BAIXA": 3}


def analisar(eventos: list[Evento], fuso_horas: int = -3) -> list[dict]:
    fuso = timezone(timedelta(hours=fuso_horas))
    grupos = sorted(agrupar(eventos), key=lambda g: min(e.time for e in g.eventos))
    linhas = [classificar(g, fuso) for g in grupos]
    # estável: dentro da mesma severidade mantém a ordem cronológica; benignos por último
    return sorted(linhas, key=lambda r: (ORDEM_SEVERIDADE[r["Severidade"]],
                                         r["Classificacao"].startswith("Benigno")))


# ---------------------------------------------------------------- anonimização
def anonimizar(eventos: list[Evento]) -> list[Evento]:
    """Troca usuários por USER001... e IPs internos por 10.99.x.y (mapa consistente)."""
    usuarios, ips = {}, {}

    def u(nome):
        if nome in ("-", ""):
            return nome
        chave = nome.lower()
        if chave not in usuarios:
            usuarios[chave] = f"USER{len(usuarios) + 1:03d}"
        return usuarios[chave]

    def i(ip):
        if ip_externo(ip) is not False:
            return ip
        if ip not in ips:
            n = len(ips) + 1
            ips[ip] = f"10.99.{n // 254}.{n % 254 or 254}"
        return ips[ip]

    for ev in eventos:
        ev.user, ev.ip = u(ev.user), i(ev.ip)
    return eventos


# ---------------------------------------------------------------- saída
def salvar_csv(linhas: list[dict], caminho: str) -> None:
    with open(caminho, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=list(linhas[0].keys()))
        w.writeheader()
        w.writerows(linhas)


def salvar_xlsx(linhas: list[dict], caminho: str) -> None:
    try:
        from openpyxl import Workbook
        from openpyxl.styles import Font, PatternFill
    except ImportError:
        sys.exit("para gerar .xlsx instale o openpyxl: pip install openpyxl")
    wb = Workbook()
    ws = wb.active
    ws.title = "Classificacao"
    cab = list(linhas[0].keys())
    ws.append(cab)
    for c in ws[1]:
        c.font = Font(bold=True)
    cores = {"ALTA": "F8CBAD", "MÉDIA": "FFE699", "BAIXA": "E2EFDA"}
    for r in linhas:
        ws.append([r[k] for k in cab])
        fill = PatternFill("solid", fgColor=cores.get(r["Severidade"], "FFFFFF"))
        for c in ws[ws.max_row]:
            c.fill = fill
    for col in ws.columns:
        ws.column_dimensions[col[0].column_letter].width = min(
            60, max(len(str(c.value)) for c in col) + 2)
    ws.freeze_panes = "A2"
    wb.save(caminho)


def imprimir(linhas: list[dict]) -> None:
    for r in linhas:
        origem = "externo" if r["Externo"] == "sim" else "interno" if r["Externo"].startswith("não") else "?"
        print(f"[{r['Severidade']}] {r['IP']} ({origem}) · {r['Tipo_Ataque']} · {r['Classificacao']}")
        print(f"    {r['Falhas']} falha(s), {r['Sucessos']} sucesso(s), "
              f"{r['Contas_com_Falha']} conta(s) com falha · {r['Inicio']} → {r['Fim']}")
        if r["Contas_Comprometidas"] != "-":
            print(f"    contas comprometidas: {r['Contas_Comprometidas']}")
        if r["Observacoes"] != "-":
            print(f"    obs: {r['Observacoes']}")
        print()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Classifica logons do Windows (4624/4625/4740) por IP de origem.")
    ap.add_argument("arquivos", nargs="+", help="um ou mais CSVs de eventos")
    ap.add_argument("-o", "--saida", help="arquivo de saída (.csv ou .xlsx)")
    ap.add_argument("--anonimizar", action="store_true", help="troca usuários e IPs internos por placeholders")
    ap.add_argument("--fuso", type=int, default=-3, help="fuso para exibir horários (padrão: -3, Brasília)")
    args = ap.parse_args(argv)

    eventos = []
    for arq in args.arquivos:
        try:
            eventos.extend(ler_csv(arq))
        except (OSError, ValueError, StopIteration) as e:
            print(f"aviso: {arq} ignorado ({e or 'arquivo vazio'})", file=sys.stderr)
    if args.anonimizar:
        eventos = anonimizar(eventos)
    linhas = analisar(eventos, args.fuso)
    if not linhas:
        print("nenhum evento 4624/4625 encontrado")
        return 1

    imprimir(linhas)
    if args.saida:
        (salvar_xlsx if args.saida.lower().endswith(".xlsx") else salvar_csv)(linhas, args.saida)
        print(f"resultado salvo em {args.saida}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
