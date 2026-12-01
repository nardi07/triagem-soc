"""Testes dos três casos de demonstração (pytest)."""
from pathlib import Path

import pytest

from classificador import analisar, anonimizar, ler_csv

EXEMPLOS = Path(__file__).resolve().parent.parent / "exemplos"


def resultado(*arquivos):
    eventos = [ev for a in arquivos for ev in ler_csv(EXEMPLOS / a)]
    return {r["IP"]: r for r in analisar(eventos)}


# ---------------------------------------------------------------- caso 1
def test_madrugada_brute_force_sem_sucesso():
    r = resultado("madrugada_no_servidor.csv")["203.0.113.88"]
    assert r["Tipo_Ataque"] == "Brute force (sem sucesso)"
    assert r["Classificacao"] == "TP provável"
    assert r["Severidade"] == "MÉDIA"
    assert (r["Falhas"], r["Sucessos"]) == (11, 0)
    assert r["Externo"] == "sim"
    assert "T1110.001" in r["ATTCK"] and "T1133" in r["ATTCK"]


def test_madrugada_4740_associado_a_conta_e_sem_linha_sem_ip():
    res = resultado("madrugada_no_servidor.csv")
    assert "-" not in res, "o 4740 não pode virar um grupo sem IP"
    assert res["203.0.113.88"]["Contas_Bloqueadas"] == "suporte.ti"


def test_madrugada_backup_nao_e_ligado_ao_ataque():
    res = resultado("madrugada_no_servidor.csv")
    backup = res["10.30.1.5"]
    assert backup["Classificacao"].startswith("Benigno")
    assert "svc_backup" not in res["203.0.113.88"]["Usuarios"]


def test_madrugada_usuario_que_errou_a_senha_e_benigno():
    r = resultado("madrugada_no_servidor.csv")["10.30.4.21"]
    assert r["Classificacao"].startswith("Benigno")
    assert r["Contas_Comprometidas"] == "-"


# ---------------------------------------------------------------- caso 2
def test_fernanda_spraying_com_sucesso():
    r = resultado("caso_fernanda.csv")["10.20.8.112"]
    assert r["Tipo_Ataque"] == "Password spraying (com sucesso)"
    assert r["Classificacao"] == "TP"
    assert r["Severidade"] == "ALTA"
    assert r["Contas_Comprometidas"] == "fernanda.lima"
    assert r["Contas_com_Falha"] == 7
    assert "T1110.003" in r["ATTCK"] and "T1078" in r["ATTCK"]
    assert "inexistente" in r["Observacoes"]


# ---------------------------------------------------------------- caso 3
def test_conta_desativada_nao_e_benigna():
    r = resultado("conta_desativada.csv")["10.30.9.40"]
    assert r["Tipo_Ataque"] == "Conta desativada em uso"
    assert r["Classificacao"] == "Inconclusivo"
    assert "paulo.ribeiro" in r["Observacoes"]
    assert "~30 min" in r["Observacoes"]


# ---------------------------------------------------------------- geral
def test_todos_os_arquivos_juntos():
    res = resultado("madrugada_no_servidor.csv", "caso_fernanda.csv", "conta_desativada.csv")
    assert res["10.20.8.112"]["Severidade"] == "ALTA"
    assert res["203.0.113.88"]["Severidade"] == "MÉDIA"
    assert res["10.30.9.40"]["Classificacao"] == "Inconclusivo"


def test_anonimizacao_mantem_ip_externo_e_troca_internos():
    eventos = anonimizar(ler_csv(EXEMPLOS / "madrugada_no_servidor.csv"))
    ips = {e.ip for e in eventos}
    usuarios = {e.user for e in eventos}
    assert "203.0.113.88" in ips
    assert not any(ip.startswith("10.30.") for ip in ips)
    assert all(u.startswith("USER") or u == "-" for u in usuarios)
    r = {x["IP"]: x for x in analisar(eventos)}["203.0.113.88"]
    assert r["Contas_Bloqueadas"].startswith("USER"), "o 4740 deve continuar associado após anonimizar"


@pytest.mark.parametrize("arquivo", ["madrugada_no_servidor.csv", "caso_fernanda.csv", "conta_desativada.csv"])
def test_le_cabecalhos_diferentes(arquivo):
    assert ler_csv(EXEMPLOS / arquivo)
