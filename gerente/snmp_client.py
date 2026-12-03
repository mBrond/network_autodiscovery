"""Camada de comunicação SNMP do gerente.

Encapsula o pysnmp (API hlapi assíncrona) atrás de métodos síncronos simples:
get, set e walk. Toda falha é convertida em exceções com mensagens em
português, para que a interface só precise exibi-las.
"""

import asyncio
import time

from pysnmp.hlapi.v3arch.asyncio import (
    CommunityData, ContextData, ObjectIdentity, ObjectType, SnmpEngine,
    UdpTransportTarget, bulk_walk_cmd, get_cmd, set_cmd,
)
from pysnmp.proto import rfc1902, rfc1905

import mib

ERROS_PDU = {
    "tooBig": "a resposta não cabe em uma única mensagem",
    "noSuchName": "objeto inexistente",
    "badValue": "valor inválido",
    "readOnly": "objeto somente leitura",
    "genErr": "erro interno no agente",
    "noAccess": "acesso negado a este objeto (fora da visão permitida para a comunidade)",
    "wrongType": "tipo de dado incompatível com o objeto",
    "wrongLength": "tamanho do valor incompatível com o objeto",
    "wrongEncoding": "codificação do valor inválida",
    "wrongValue": "valor fora do permitido para o objeto",
    "noCreation": "o objeto não existe e não pode ser criado",
    "inconsistentValue": "valor inconsistente com o estado atual do agente",
    "resourceUnavailable": "recurso indisponível no agente",
    "commitFailed": "falha ao aplicar a alteração",
    "undoFailed": "falha ao desfazer a alteração",
    "authorizationError": "comunidade sem permissão para esta operação",
    "notWritable": "o objeto não permite escrita",
    "inconsistentName": "nome de objeto inconsistente",
}

TIPOS_SET = {
    "i": ("Integer32", rfc1902.Integer32),
    "u": ("Gauge32/Unsigned32", rfc1902.Gauge32),
    "s": ("OctetString (texto)", rfc1902.OctetString),
    "a": ("IpAddress", rfc1902.IpAddress),
}


class ErroSnmp(Exception):
    """Erro de SNMP já explicado para o usuário."""

    def __init__(self, mensagem, codigo=None):
        super().__init__(mensagem)
        self.codigo = codigo


class AgenteIndisponivel(ErroSnmp):
    """O agente não respondeu (parado, endereço errado ou comunidade incorreta)."""


class Valor:
    def __init__(self, oid: tuple, objeto: mib.ObjetoMib, indice: tuple, bruto, erro: str = None):
        self.oid = oid
        self.objeto = objeto
        self.indice = indice
        self.bruto = bruto
        self.erro = erro

    @property
    def nome(self) -> str:
        if self.objeto is None:
            return ".".join(map(str, self.oid))
        if self.objeto.eh_coluna:
            return f"{self.objeto.nome}.{mib.texto_indice(self.objeto, self.indice)}"
        return f"{self.objeto.nome}.{'.'.join(map(str, self.indice))}"

    @property
    def tipo(self) -> str:
        if self.erro:
            return "-"
        return self.objeto.tipo if self.objeto else type(self.bruto).__name__

    @property
    def texto(self) -> str:
        if self.erro:
            return self.erro
        return formatar(self.objeto, self.bruto)


def formatar(objeto: mib.ObjetoMib | None, valor) -> str:
    """Converte o valor recebido em texto legível, segundo a MIB."""
    if objeto is None:
        return valor.prettyPrint()
    return mib.formatar(objeto, valor)


def nome_oid(oid: tuple) -> str:
    """Nome legível de um OID da MIB (ex.: scannerNetwork.0), ou o OID numérico."""
    if oid in mib.SUBARVORES:
        return mib.SUBARVORES[oid]
    objeto, indice = mib.buscar_objeto(oid)
    if objeto is None:
        return ".".join(map(str, oid))
    return Valor(oid, objeto, indice, None).nome


def _erro_variavel(valor) -> str | None:
    if isinstance(valor, rfc1905.NoSuchObject):
        return "noSuchObject: objeto não existe no agente"
    if isinstance(valor, rfc1905.NoSuchInstance):
        return "noSuchInstance: a instância não existe"
    if isinstance(valor, rfc1905.EndOfMibView):
        return "endOfMibView: fim da árvore MIB"
    return None


class GerenteSnmp:
    def __init__(self, host="127.0.0.1", porta=1161, comunidade="public",
                 timeout=2.0, tentativas=1, observador=None):
        self.host = host
        self.porta = porta
        self.comunidade = comunidade
        self.timeout = timeout
        self.tentativas = tentativas
        self.observador = observador

        self._loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self._loop)
        self._engine = SnmpEngine()
        self._alvo = None

    def _executar(self, coro):
        return self._loop.run_until_complete(coro)

    def _avisar(self, texto: str):
        if self.observador is not None:
            self.observador(texto)

    def _operacao(self, comando: str, descricao: str, coro, resumo):
        """Executa uma requisição, avisando o observador do envio e do resultado."""
        self._avisar(f"→ {comando} {self.host}:{self.porta} (v2c, comunidade "
                     f"'{self.comunidade}') {descricao}")
        inicio = time.perf_counter()
        try:
            resultado = self._executar(coro)
        except AgenteIndisponivel:
            self._avisar(f"← sem resposta após {time.perf_counter() - inicio:.1f} s")
            raise
        except ErroSnmp as exc:
            ms = (time.perf_counter() - inicio) * 1000
            self._avisar(f"← resposta com erro {exc.codigo or 'de comunicação'} em {ms:.0f} ms")
            raise
        ms = (time.perf_counter() - inicio) * 1000
        self._avisar(f"← {resumo(resultado)} em {ms:.0f} ms")
        return resultado

    async def _destino(self):
        if self._alvo is None:
            try:
                self._alvo = await UdpTransportTarget.create(
                    (self.host, self.porta), timeout=self.timeout, retries=self.tentativas)
            except Exception as exc:
                raise AgenteIndisponivel(f"Não foi possível resolver o endereço {self.host!r}: {exc}") from None
        return self._alvo

    def _auth(self):
        return CommunityData(self.comunidade, mpModel=1)

    def _checar(self, erro_ind, erro_status, erro_idx, varbinds):
        if erro_ind:
            if "timeout" in str(erro_ind).lower() or "timed out" in str(erro_ind).lower():
                raise AgenteIndisponivel(
                    f"O agente em {self.host}:{self.porta} não respondeu "
                    f"(timeout de {self.timeout}s, {self.tentativas} nova(s) tentativa(s)). "
                    "Verifique se ele está em execução, o endereço/porta e a comunidade.")
            raise ErroSnmp(f"Falha de comunicação: {erro_ind}")
        if erro_status:
            codigo = erro_status.prettyPrint()
            alvo = ""
            if erro_idx and 0 < int(erro_idx) <= len(varbinds):
                alvo = f" em {self._valor(varbinds[int(erro_idx) - 1]).nome}"
            raise ErroSnmp(f"O agente recusou a operação{alvo}: {codigo} ("
                            f"{ERROS_PDU.get(codigo, 'erro desconhecido')})", codigo)

    def _valor(self, varbind) -> Valor:
        nome, valor = varbind
        oid = tuple(nome)
        objeto, indice = mib.buscar_objeto(oid)
        return Valor(oid, objeto, indice, valor, _erro_variavel(valor))

    def fechar(self):
        try:
            self._engine.close_dispatcher()
        finally:
            pendentes = asyncio.all_tasks(self._loop)
            for tarefa in pendentes:
                tarefa.cancel()
            if pendentes:
                self._loop.run_until_complete(asyncio.gather(*pendentes, return_exceptions=True))
            self._loop.close()

    def get(self, *oids: tuple) -> list[Valor]:
        """GET de uma ou mais instâncias."""
        async def _get():
            resp = await get_cmd(self._engine, self._auth(), await self._destino(), ContextData(),
                                 *[ObjectType(ObjectIdentity(o)) for o in oids])
            self._checar(*resp)
            return [self._valor(vb) for vb in resp[3]]

        nomes = [nome_oid(o) for o in oids]
        descricao = ", ".join(nomes if len(nomes) <= 3 else nomes[:2] + [f"… ({len(nomes)} OIDs)"])
        return self._operacao("GET", descricao, _get(),
                              lambda r: f"{len(r)} variável(is) recebida(s)")

    def walk(self, raiz: tuple, repeticoes: int = 25) -> list[Valor]:
        """Percorre uma subárvore usando GETBULK (SNMPv2c)."""
        pdus = 0

        async def _walk():
            nonlocal pdus
            valores = []
            async for resp in bulk_walk_cmd(
                    self._engine, self._auth(), await self._destino(), ContextData(),
                    0, repeticoes, ObjectType(ObjectIdentity(raiz)), lexicographicMode=False):
                pdus += 1
                self._checar(*resp)
                for vb in resp[3]:
                    v = self._valor(vb)
                    if v.erro is None and v.oid[:len(raiz)] == raiz:
                        valores.append(v)
            return valores

        return self._operacao(
            "GETBULK", f"{nome_oid(raiz)} (non-repeaters=0, max-repetitions={repeticoes})", _walk(),
            lambda r: f"{len(r)} variável(is) em {pdus} resposta(s)")

    def set(self, oid: tuple, valor_snmp) -> Valor:
        """SET de uma instância com um valor pysnmp já tipado."""
        async def _set():
            resp = await set_cmd(self._engine, self._auth(), await self._destino(), ContextData(),
                                 ObjectType(ObjectIdentity(oid), valor_snmp))
            self._checar(*resp)
            return self._valor(resp[3][0])

        return self._operacao(
            "SET", f"{nome_oid(oid)} = {valor_snmp.prettyPrint()!r} ({type(valor_snmp).__name__})",
            _set(), lambda r: "SET aceito")

    def ler_configuracao(self) -> list[Valor]:
        return self.get(*[obj.oid + (0,) for obj in mib.ESCALARES])

    def ler_tabela(self) -> list[dict]:
        """Devolve a scannerResultTable como lista de linhas {coluna: Valor}."""
        linhas: dict[tuple, dict] = {}
        for v in self.walk(mib.OID_LINHA):
            if v.objeto is not None:
                linhas.setdefault(v.indice, {})[v.objeto.nome] = v
        return [linhas[i] for i in sorted(linhas)]

    def escrever(self, objeto: mib.ObjetoMib, texto: str, indice: tuple = (0,)) -> Valor:
        """Valida o valor segundo a MIB e faz o SET."""
        if not objeto.gravavel:
            raise mib.ErroValidacao(f"{objeto.nome} é {objeto.acesso} na MIB e não pode ser alterado")
        valor = mib.validar(objeto, texto)
        return self.set(objeto.oid + indice, mib.valor_snmp(objeto, valor))
