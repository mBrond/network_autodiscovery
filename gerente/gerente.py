"""Gerente SNMP para o agente do scanner de rede (SNMP-SCANNER-MIB).

Interface de terminal que consulta e altera, via SNMPv2c, as informações
publicadas pelo agente do Trabalho 3.

Uso:
    python gerente.py [--host 127.0.0.1] [--porta 1161] [--comunidade public] [--mibs ../mibs]
"""

import argparse
import os
import sys
import time
from datetime import datetime

import mib
from snmp_client import (TIPOS_SET, AgenteIndisponivel, GerenteSnmp,
                         ErroSnmp, Valor)

os.system("")

VERDE, VERMELHO, AMARELO, CIANO, CINZA, NEGRITO, RESET = (
    "\033[32m", "\033[31m", "\033[33m", "\033[36m", "\033[90m", "\033[1m", "\033[0m")

COR_STATUS = {"on": VERDE, "off": VERMELHO, "returned": AMARELO}


def ok(msg):
    print(f"{VERDE}[+] {msg}{RESET}")


def erro(msg):
    print(f"{VERMELHO}[-] {msg}{RESET}")


def aviso(msg):
    print(f"{AMARELO}[!] {msg}{RESET}")


def indicador_snmp(texto):
    """Mostra cada requisição SNMP enviada (→) e o resultado recebido (←)."""
    print(f"{CINZA}[SNMP] {texto}{RESET}")


def titulo(msg):
    print(f"\n{NEGRITO}[*] {msg}{RESET}")


def tabela(cabecalho, linhas, cores=None):
    """Imprime uma tabela no mesmo formato do relatório do agente (Scanner.imprimir_relatorio)."""
    larguras = [max(len(str(c)) for c in col) for col in zip(cabecalho, *linhas)]
    total = sum(larguras) + 3 * (len(larguras) - 1) + 2
    print("=" * total)
    print(" " + " | ".join(f"{str(h).upper():<{w}}" for h, w in zip(cabecalho, larguras)))
    print("=" * total)
    for i, linha in enumerate(linhas):
        celulas = []
        for j, (c, w) in enumerate(zip(linha, larguras)):
            cor = cores[i][j] if cores and cores[i][j] else ""
            celulas.append(f"{cor}{str(c):<{w}}{RESET if cor else ''}")
        print(" " + " | ".join(celulas))
    print("=" * total)


def ler(prompt: str) -> str:
    return input(prompt).replace("﻿", "").strip()


def perguntar(msg, padrao=None):
    sufixo = f" [{padrao}]" if padrao is not None else ""
    resposta = ler(f"{msg}{sufixo}: ")
    return resposta if resposta else (str(padrao) if padrao is not None else "")


def confirmar(msg) -> bool:
    return perguntar(f"{msg} (s/n)", "n").lower() in ("s", "sim", "y")


def nome_no(oid: tuple) -> str:
    """Nome do nó da MIB que contém o OID (ex.: scannerConfig)."""
    return mib.SUBARVORES.get(oid, ".".join(map(str, oid)))


def mostrar_configuracao(g: GerenteSnmp, detalhes: bool = True):
    valores = g.ler_configuracao()
    titulo(f"Configuração do scanner ({nome_no(mib.ESCALARES[0].oid[:-1])})")
    tabela(["Objeto", "Tipo", "Valor", "Acesso"],
           [[v.nome, v.tipo, v.texto, v.objeto.acesso] for v in valores])
    if detalhes:
        print(f"\n  {NEGRITO}DESCRIPTION (MIB){RESET}")
        for obj in mib.ESCALARES:
            print(f"  {CIANO}{obj.nome}{RESET}: {obj.resumo or '(sem descrição)'}")


def mostrar_tabela(g: GerenteSnmp):
    linhas = g.ler_tabela()
    tabela_mib = nome_no(mib.OID_TABELA)
    titulo(f"{mib.descricao(tabela_mib).rstrip('.') or 'Tabela'} ({tabela_mib}): {len(linhas)} linha(s)")
    if not linhas:
        aviso("A tabela está vazia: nenhum dispositivo no histórico do scanner.")
        return

    def texto(linha, coluna):
        v = linha.get(coluna)
        return v.texto if v else "?"

    def status(linha):
        v = linha.get("scannerDeviceStatus")
        return mib.POR_NOME["scannerdevicestatus"].enum.get(int(v.bruto), "?") if v else "?"

    def curto(t):
        return t if len(t) <= 28 else t[:27] + "…"

    dados, cores = [], []
    for linha in linhas:
        cor = COR_STATUS.get(status(linha))
        dados.append([curto(texto(linha, c.nome)) for c in mib.COLUNAS])
        cores.append([cor if c.nome == "scannerDeviceStatus" else None for c in mib.COLUNAS])
    tabela([c.rotulo for c in mib.COLUNAS], dados, cores)

    contagem = {}
    for linha in linhas:
        contagem[status(linha)] = contagem.get(status(linha), 0) + 1
    print("\n  " + "   ".join(f"{COR_STATUS.get(k, '')}{k}: {n}{RESET}" for k, n in sorted(contagem.items())))


def monitorar(g: GerenteSnmp):
    intervalo = perguntar("Intervalo de atualização em segundos", 5)
    try:
        intervalo = max(1.0, float(intervalo))
    except ValueError:
        erro("Intervalo inválido.")
        return
    try:
        while True:
            os.system("cls" if os.name == "nt" else "clear")
            print(f"{NEGRITO}Monitorando {g.host}:{g.porta}, atualizado às "
                  f"{datetime.now():%H:%M:%S} (Ctrl+C para voltar ao menu){RESET}")
            try:
                mostrar_configuracao(g, detalhes=False)
                mostrar_tabela(g)
            except ErroSnmp as exc:
                erro(str(exc))
            time.sleep(intervalo)
    except KeyboardInterrupt:
        print()


def consultar_oid(g: GerenteSnmp):
    print("Informe um OID numérico (1.3.6.1.3.99.1.2.0) ou um nome "
          "(scannerNetwork, scannerIpAddress.aa:bb:cc:dd:ee:ff).")
    oid = mib.converter_oid(perguntar("OID ou nome"))
    v = g.get(oid)[0]
    titulo("Resultado do GET")
    if v.erro:
        aviso(f"{v.nome}: {v.erro}")
    else:
        tabela(["Objeto", "OID", "Tipo", "Valor"],
               [[v.nome, ".".join(map(str, v.oid)), v.tipo, v.texto]])


def percorrer_mib(g: GerenteSnmp):
    valores = g.walk(mib.OID_BASE)
    titulo(f"WALK em {nome_no(mib.OID_BASE)} ({'.'.join(map(str, mib.OID_BASE))}): {len(valores)} variável(is)")
    tabela(["Objeto", "Tipo", "Valor"], [[v.nome, v.tipo, v.texto] for v in valores])


def mostrar_resultado_set(v: Valor, enviado: str | None = None):
    if enviado is not None and enviado != v.texto:
        ok(f"SET aceito pelo agente: {v.nome} ← {enviado} (o agente respondeu {v.texto})")
    else:
        ok(f"SET aceito pelo agente: {v.nome} = {v.texto}")


def alterar_rede(g: GerenteSnmp):
    obj = mib.POR_NOME["scannernetwork"]
    atual = g.get(obj.oid + (0,))[0]
    print(f"{obj.nome}: {obj.resumo}")
    print(f"Sub-rede atual: {atual.texto}")
    novo = perguntar(f"Nova sub-rede ({obj.restricoes})")
    if not novo:
        aviso("Nada alterado.")
        return
    mostrar_resultado_set(g.escrever(obj, novo))
    print("  O scanner passa a varrer a nova sub-rede a partir da próxima varredura.")


def limpar_historico(g: GerenteSnmp):
    obj = mib.POR_NOME["scannerclearhistory"]
    total = g.get(mib.POR_NOME["scannerdevicecount"].oid + (0,))[0]
    if not confirmar(f"Apagar o histórico com {total.texto} dispositivo(s)?"):
        aviso("Operação cancelada.")
        return
    mostrar_resultado_set(g.escrever(obj, "clear"), enviado=mib.formatar(obj, mib.validar(obj, "clear")))
    print(f"  {obj.nome} (DESCRIPTION): {obj.frases(2)}")
    depois = g.get(mib.POR_NOME["scannerdevicecount"].oid + (0,))[0]
    print(f"  scannerDeviceCount agora: {depois.texto} "
          "(os dispositivos online reaparecem nas próximas varreduras)")


def escrita_avancada(g: GerenteSnmp):
    print("Envia um SET para qualquer OID. Objetos conhecidos da MIB são validados "
          "com o tipo e as restrições da MIB;\nobjetos somente leitura são enviados "
          "assim mesmo, para mostrar a resposta do agente.")
    oid = mib.converter_oid(perguntar("OID ou nome"))
    obj, indice = mib.buscar_objeto(oid)

    if obj is not None:
        print(f"Objeto: {obj.nome} ({obj.tipo}, {obj.acesso}{', ' + obj.restricoes if obj.restricoes else ''})")
        if obj.resumo:
            print(f"  {obj.resumo}")
        texto = perguntar("Valor")
        valor = mib.validar(obj, texto)
        if not obj.gravavel:
            aviso(f"{obj.nome} é {obj.acesso} na MIB; enviando para conferir a resposta do agente…")
        mostrar_resultado_set(g.set(oid, mib.valor_snmp(obj, valor)), mib.formatar(obj, valor))
        return

    aviso("OID não pertence à SNMP-SCANNER-MIB: o valor será enviado sem validação local.")
    print("Tipos: " + ", ".join(f"{k} = {nome}" for k, (nome, _) in TIPOS_SET.items()))
    tipo = perguntar("Tipo", "i").lower()
    if tipo not in TIPOS_SET:
        erro("Tipo inválido.")
        return
    texto = perguntar("Valor")
    classe = TIPOS_SET[tipo][1]
    try:
        valor = classe(int(texto)) if tipo in ("i", "u") else classe(texto)
    except Exception:
        erro(f"{texto!r} não é um valor válido para {TIPOS_SET[tipo][0]}.")
        return
    mostrar_resultado_set(g.set(oid, valor))


def configurar_conexao(g: GerenteSnmp) -> GerenteSnmp:
    titulo("Conexão com o agente")
    host = perguntar("Endereço", g.host)
    porta = perguntar("Porta", g.porta)
    comunidade = perguntar("Comunidade", g.comunidade)
    timeout = perguntar("Timeout (s)", g.timeout)
    try:
        novo = GerenteSnmp(host, int(porta), comunidade, float(timeout), g.tentativas,
                           observador=g.observador)
    except ValueError:
        erro("Porta ou timeout inválidos; mantendo a conexão anterior.")
        return g
    g.fechar()
    ok(f"Usando {host}:{porta}, comunidade {comunidade!r}.")
    return novo


OPCOES = [
    ("1", "Ver configuração do scanner", mostrar_configuracao),
    ("2", "Ver tabela de dispositivos", mostrar_tabela),
    ("3", "Monitorar (atualização automática)", monitorar),
    ("4", "Alterar sub-rede monitorada (scannerNetwork)", alterar_rede),
    ("5", "Limpar histórico de dispositivos (scannerClearHistory)", limpar_historico),
    ("6", "Consultar por OID ou nome (GET)", consultar_oid),
    ("7", "Escrita avançada por OID (SET)", escrita_avancada),
    ("8", "Percorrer toda a MIB (WALK/GETBULK)", percorrer_mib),
]


def menu(g: GerenteSnmp):
    while True:
        print(f"\n{NEGRITO}Gerente SNMP (SNMP-SCANNER-MIB){RESET}   "
              f"agente {g.host}:{g.porta}, comunidade {g.comunidade!r}, SNMPv2c")
        for chave, texto, _ in OPCOES:
            print(f"  {chave}) {texto}")
        print("  c) Configurar conexão\n  0) Sair")

        try:
            escolha = ler("> ").lower()
        except (EOFError, KeyboardInterrupt):
            print()
            return g

        if escolha == "0":
            return g
        if escolha == "c":
            g = configurar_conexao(g)
            continue
        acao = next((f for k, _, f in OPCOES if k == escolha), None)
        if acao is None:
            erro("Opção inválida.")
            continue
        try:
            acao(g)
        except AgenteIndisponivel as exc:
            erro(f"Agente indisponível: {exc}")
        except ErroSnmp as exc:
            erro(str(exc))
        except mib.ErroOid as exc:
            erro(str(exc))
        except mib.ErroValidacao as exc:
            erro(f"Valor recusado antes do envio: {exc}")
        except KeyboardInterrupt:
            print()
            aviso("Operação interrompida.")
        except EOFError:
            print()
            return g


def main():
    p = argparse.ArgumentParser(description="Gerente SNMP para a SNMP-SCANNER-MIB")
    p.add_argument("--host", default="127.0.0.1", help="endereço do agente (padrão: 127.0.0.1)")
    p.add_argument("--porta", type=int, default=1161, help="porta UDP do agente (padrão: 1161)")
    p.add_argument("--comunidade", default="public", help="comunidade SNMPv2c (padrão: public)")
    p.add_argument("--timeout", type=float, default=2.0, help="tempo de espera por resposta, em s (padrão: 2)")
    p.add_argument("--tentativas", type=int, default=1, help="novas tentativas após timeout (padrão: 1)")
    p.add_argument("--sem-indicador", action="store_true",
                   help="não mostrar as linhas [SNMP] com cada requisição enviada")
    p.add_argument("--mibs", default=None,
                   help=f"pasta com o arquivo {mib.MIB_NOME}.mib (padrão: {mib.PASTA_MIB_PADRAO})")
    args = p.parse_args()

    try:
        origem = mib.carregar(args.mibs)
    except mib.ErroCarregarMib as exc:
        erro(str(exc))
        return 1
    print(f"{CINZA}MIB carregada: {origem}{RESET}")

    g = GerenteSnmp(args.host, args.porta, args.comunidade, args.timeout, args.tentativas,
                    observador=None if args.sem_indicador else indicador_snmp)
    try:
        g = menu(g)
    finally:
        g.fechar()
    print("Até logo!")


if __name__ == "__main__":
    sys.exit(main())
