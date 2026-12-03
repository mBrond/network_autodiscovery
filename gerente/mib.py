"""Objetos da SNMP-SCANNER-MIB usados pelo gerente, lidos da própria MIB.

O gerente carrega o arquivo mibs/SNMP-SCANNER-MIB.mib, como faria um gerente
SNMP real. Na primeira execução o pysmi compila a MIB (com as DESCRIPTIONs) e
guarda o resultado em ~/.pysnmp/gerente-mibs; nas seguintes, só recompila se
o arquivo .mib tiver mudado.

Tudo o que o gerente sabe sobre os objetos vem da MIB:
  - OIDs, nomes, tipos, MAX-ACCESS, UNITS e DESCRIPTION;
  - enums, faixas de valores e tamanhos (restrições do SYNTAX);
  - a estrutura: módulo, tabela, linha e o INDEX da linha;
  - a formatação dos valores (DISPLAY-HINT das textual conventions, como o
    MacAddress) e o tipo exato usado na codificação do SET.

A única regra que não está na MIB de forma processável é o formato
REDE/MÁSCARA de scannerNetwork, descrito apenas na DESCRIPTION; ela está em
REGRAS_EXTRAS.

carregar() precisa ser chamada antes de usar o restante do módulo.
"""

import ipaddress
import re
from pathlib import Path

MIB_NOME = "SNMP-SCANNER-MIB"
PASTA_MIB_PADRAO = Path(__file__).resolve().parent.parent / "mibs"
PASTA_CACHE = Path.home() / ".pysnmp" / "gerente-mibs"
PASTA_AGENTE = Path.home() / ".pysnmp" / "mibs"

TIPOS_CONHECIDOS = ("MacAddress", "DisplayString", "IpAddress", "Gauge32",
                    "Unsigned32", "Counter32", "TimeTicks", "Integer32", "OctetString")
TIPOS_INTEIROS = ("Integer32", "Gauge32", "Unsigned32", "Counter32", "TimeTicks")


class ObjetoMib:
    def __init__(self, nome: str, oid: tuple, tipo: str, acesso: str, descricao: str = "",
                 enum: dict = None, unidade: str = "", faixa: tuple = None, tamanho: tuple = None,
                 eh_coluna: bool = False, sintaxe=None):
        self.nome = nome
        self.oid = oid
        self.tipo = tipo
        self.acesso = acesso
        self.descricao = descricao
        self.enum = enum or {}
        self.unidade = unidade
        self.faixa = faixa
        self.tamanho = tamanho
        self.eh_coluna = eh_coluna
        self.sintaxe = sintaxe

    @property
    def gravavel(self) -> bool:
        return self.acesso == "read-write"

    @property
    def rotulo(self) -> str:
        """Rótulo curto derivado do nome: scannerDeviceCount -> Device Count."""
        return rotulo(self.nome)

    @property
    def resumo(self) -> str:
        """Primeira frase da DESCRIPTION."""
        return frases(self.descricao, 1)

    def frases(self, n: int) -> str:
        """As n primeiras frases da DESCRIPTION."""
        return frases(self.descricao, n)

    @property
    def restricoes(self) -> str:
        """Restrições do SYNTAX em texto: '1=clear, 2=idle', '0..3', 'tamanho 0..64'."""
        if self.enum:
            return ", ".join(f"{k}={v}" for k, v in self.enum.items())
        if self.faixa:
            return f"{self.faixa[0]}..{self.faixa[1]}"
        if self.tamanho:
            a, b = self.tamanho
            return f"tamanho {a}" if a == b else f"tamanho {a}..{b}"
        return ""


MODULO = None
OID_BASE = OID_TABELA = OID_LINHA = ()
ESCALARES: list[ObjetoMib] = []
COLUNAS: list[ObjetoMib] = []
TODOS_OBJETOS: list[ObjetoMib] = []
POR_NOME: dict[str, ObjetoMib] = {}
SUBARVORES: dict[tuple, str] = {}
DESCRICOES: dict[str, str] = {}
_LINHA = None
_PREFIXO = ""


class ErroCarregarMib(RuntimeError):
    """A MIB não pôde ser encontrada, compilada ou carregada."""


class ErroOid(ValueError):
    """OID ou nome de objeto inválido."""


class ErroValidacao(ValueError):
    """Valor incompatível com o tipo ou as restrições do objeto."""


def frases(texto: str, n: int = 1) -> str:
    """As n primeiras frases de um texto (o pysmi junta as linhas e os parágrafos)."""
    partes = re.split(r"(?<=[.!?])\s+(?=[A-Z])", " ".join(texto.split()))
    return " ".join(partes[:n])


def rotulo(nome: str) -> str:
    if _PREFIXO and nome.startswith(_PREFIXO) and len(nome) > len(_PREFIXO):
        nome = nome[len(_PREFIXO):]
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", nome[0].upper() + nome[1:])


def _compilar(mib_dir: Path) -> str:
    """Compila a MIB com o pysmi, se necessário. Devolve o status do pysmi."""
    try:
        from pysmi.codegen import PySnmpCodeGen
        from pysmi.compiler import MibCompiler
        from pysmi.parser import SmiV1CompatParser
        from pysmi.reader import FileReader
        from pysmi.searcher import PyFileSearcher, PyPackageSearcher, StubSearcher
        from pysmi.writer import PyFileWriter
    except ImportError:
        return "sem-pysmi"

    PASTA_CACHE.mkdir(parents=True, exist_ok=True)
    compilador = MibCompiler(SmiV1CompatParser(), PySnmpCodeGen(), PyFileWriter(str(PASTA_CACHE)))
    compilador.add_sources(FileReader(str(mib_dir)))
    compilador.add_searchers(
        PyFileSearcher(str(PASTA_CACHE)),
        *[PyPackageSearcher(p) for p in PySnmpCodeGen.defaultMibPackages],
        StubSearcher(*[m for m in PySnmpCodeGen.baseMibs if m not in PySnmpCodeGen.fakeMibs]),
    )
    resultado = compilador.compile(MIB_NOME, genTexts=True)
    return str(resultado.get(MIB_NOME, "missing"))


def _faixa(sintaxe, classe_base, nome_restricao):
    """Faixa (mín, máx) definida pela MIB para o objeto, sem a faixa do tipo base."""
    from pyasn1.type import constraint

    tipo = getattr(constraint, nome_restricao)

    def achatar(c):
        if type(c) is tipo:
            yield c
        elif isinstance(c, (constraint.ConstraintsIntersection, constraint.ConstraintsUnion)):
            for filho in c:
                yield from achatar(filho)

    do_tipo_base = set(achatar(classe_base.subtypeSpec))
    proprias = [c for c in achatar(sintaxe.subtypeSpec) if c not in do_tipo_base]
    if not proprias:
        return None
    return (max(c.start for c in proprias), min(c.stop for c in proprias))


def _tipo(sintaxe):
    """Nome do tipo na MIB e a classe ASN.1 base do pysnmp."""
    from pysnmp.proto import rfc1902

    nome = None
    for classe in type(sintaxe).__mro__:
        if nome is None and classe.__name__ in TIPOS_CONHECIDOS:
            nome = classe.__name__
        if classe.__module__ == rfc1902.__name__:
            return nome or classe.__name__, classe
    return nome or type(sintaxe).__name__, type(sintaxe)


def _texto(simbolo) -> str:
    try:
        return (simbolo.getDescription() or "").strip()
    except AttributeError:
        return ""


def _objeto(simbolo, eh_coluna: bool) -> ObjetoMib:
    sintaxe = simbolo.getSyntax()
    tipo, classe_base = _tipo(sintaxe)
    try:
        enum = {int(v): k for k, v in sintaxe.namedValues.items()}
    except AttributeError:
        enum = {}
    acesso = simbolo.getMaxAccess().replace("readonly", "read-only") \
                                   .replace("readwrite", "read-write")
    return ObjetoMib(
        nome=simbolo.label,
        oid=tuple(simbolo.name),
        tipo=tipo,
        acesso=acesso,
        descricao=_texto(simbolo),
        enum=enum,
        unidade=simbolo.getUnits() if hasattr(simbolo, "getUnits") else "",
        faixa=None if enum else _faixa(sintaxe, classe_base, "ValueRangeConstraint"),
        tamanho=_faixa(sintaxe, classe_base, "ValueSizeConstraint"),
        eh_coluna=eh_coluna,
        sintaxe=sintaxe,
    )


def carregar(mib_dir: Path | str | None = None) -> str:
    """Carrega a SNMP-SCANNER-MIB e preenche as tabelas do módulo.

    Devolve uma frase curta sobre a origem da MIB, para exibir ao usuário.
    """
    global MODULO, OID_BASE, OID_TABELA, OID_LINHA, _LINHA, _PREFIXO
    from pysnmp.smi import builder, error

    mib_dir = Path(mib_dir) if mib_dir else PASTA_MIB_PADRAO
    arquivo = next((mib_dir / f"{MIB_NOME}{ext}" for ext in ("", ".mib", ".my", ".txt")
                    if (mib_dir / f"{MIB_NOME}{ext}").is_file()), None)

    status = _compilar(mib_dir) if arquivo is not None else "sem-arquivo"
    if status in ("compiled", "untouched"):
        origem = f"{arquivo} ({'compilada agora' if status == 'compiled' else 'compilação em cache'})"
    elif status == "sem-pysmi":
        origem = f"{arquivo.name} encontrado, mas o pysmi não está instalado"
    elif status == "sem-arquivo":
        origem = f"{MIB_NOME} não encontrada em {mib_dir}"
    else:
        raise ErroCarregarMib(f"Falha ao compilar {arquivo}: pysmi retornou '{status}'")

    mib_builder = builder.MibBuilder()
    mib_builder.loadTexts = True
    if status in ("compiled", "untouched"):
        pastas = [PASTA_CACHE]
    else:
        pastas = [d for d in (PASTA_CACHE, PASTA_AGENTE) if (d / f"{MIB_NOME}.py").is_file()][:1]
    mib_builder.add_mib_sources(*[builder.DirMibSource(str(d)) for d in pastas])
    try:
        mib_builder.load_modules(MIB_NOME)
    except error.MibNotFoundError:
        dica = ("instale o pysmi: pip install pysnmp-pysmi==6.0.1"
                if arquivo is not None else
                f"informe a pasta da MIB com --mibs (procurada em {mib_dir})")
        raise ErroCarregarMib(f"Não foi possível carregar a {MIB_NOME}: {origem}; {dica}") from None
    if status not in ("compiled", "untouched"):
        origem = f"{pastas[0] / (MIB_NOME + '.py')} ({origem}; usando a versão já compilada)"

    simbolos = mib_builder.mibSymbols[MIB_NOME]
    (ModuleIdentity, MibIdentifier, MibTable, MibTableRow, MibScalar,
     MibTableColumn) = mib_builder.import_symbols(
        "SNMPv2-SMI", "ModuleIdentity", "MibIdentifier", "MibTable", "MibTableRow",
        "MibScalar", "MibTableColumn")

    def do_tipo(classe):
        return sorted((s for n, s in simbolos.items() if not n.startswith(("_", "PYSNMP"))
                       and isinstance(s, classe)), key=lambda s: tuple(s.name))

    modulo = simbolos["PYSNMP_MODULE_ID"]
    tabelas, linhas = do_tipo(MibTable), do_tipo(MibTableRow)
    if not tabelas or not linhas:
        raise ErroCarregarMib(f"A {MIB_NOME} carregada não tem tabela")

    MODULO = modulo
    OID_BASE = tuple(modulo.name)
    OID_TABELA, OID_LINHA = tuple(tabelas[0].name), tuple(linhas[0].name)
    _LINHA = linhas[0]

    nomes = [s.label for s in do_tipo(MibScalar) + do_tipo(MibTableColumn)]
    _PREFIXO = re.match(r"[a-z]*", min(nomes)).group() if nomes else ""
    if not all(n.startswith(_PREFIXO) for n in nomes):
        _PREFIXO = ""

    ESCALARES[:] = [_objeto(s, False) for s in do_tipo(MibScalar)
                  if not isinstance(s, MibTableColumn)]
    COLUNAS[:] = [_objeto(s, True) for s in do_tipo(MibTableColumn)]
    TODOS_OBJETOS[:] = ESCALARES + COLUNAS
    POR_NOME.clear()
    POR_NOME.update({obj.nome.lower(): obj for obj in TODOS_OBJETOS})
    SUBARVORES.clear()
    SUBARVORES.update({tuple(s.name): s.label for s in
                       do_tipo(ModuleIdentity) + do_tipo(MibIdentifier) + tabelas + linhas})
    DESCRICOES.clear()
    DESCRICOES.update({s.label: _texto(s) for n, s in simbolos.items()
                       if not n.startswith(("_", "PYSNMP")) and hasattr(s, "getDescription")})
    return origem


def descricao(nome: str) -> str:
    """Primeira frase da DESCRIPTION de qualquer símbolo da MIB."""
    return frases(DESCRICOES.get(nome, ""))


def buscar_objeto(oid: tuple):
    """Devolve (objeto, índice da instância) para um OID conhecido, ou (None, None)."""
    for obj in TODOS_OBJETOS:
        n = len(obj.oid)
        if oid[:n] == obj.oid and len(oid) > n:
            return obj, oid[n:]
    return None, None


def texto_indice(obj: ObjetoMib, indice: tuple) -> str:
    """Índice da instância em texto, segundo o INDEX e o DISPLAY-HINT da MIB.

    Para a scannerResultTable: (170, 187, 204, 221, 238, 255) -> aa:bb:cc:dd:ee:ff.
    """
    if obj.eh_coluna and _LINHA is not None:
        try:
            return ".".join(v.prettyPrint() for v in _LINHA.getIndicesFromInstId(indice))
        except Exception:
            pass
    return ".".join(map(str, indice))


def _indice_de_texto(texto: str) -> tuple:
    """Converte o índice digitado em sub-identificadores, segundo o INDEX da tabela."""
    if re.fullmatch(r"\d+(\.\d+)*", texto):
        return tuple(int(p) for p in texto.split("."))
    nomes = [nome for _, _, nome in _LINHA.getIndexNames()]
    colunas = [POR_NOME[n.lower()] for n in nomes]
    partes = texto.split(".") if len(colunas) > 1 else [texto]
    if len(partes) != len(colunas):
        raise ErroOid(f"Índice inválido: {texto!r} (INDEX da tabela: {', '.join(nomes)})")
    valores = []
    for coluna, parte in zip(colunas, partes):
        try:
            valores.append(coluna.sintaxe.clone(parte))
        except Exception:
            raise ErroOid(f"Índice inválido: {parte!r} não é um {coluna.tipo} "
                           f"válido para {coluna.nome}") from None
    return tuple(_LINHA.getInstIdFromIndices(*valores))


def converter_oid(texto: str) -> tuple:
    """Converte a entrada do usuário em um OID numérico.

    Aceita:
      - OID numérico: 1.3.6.1.3.99.1.2.0 ou .1.3.6.1.3.99.1.2.0
      - nome de escalar: scannerNetwork ou scannerNetwork.0
      - nome de coluna + índice no formato da MIB: scannerIpAddress.aa:bb:cc:dd:ee:ff
      - nome de coluna + índice numérico: scannerIpAddress.170.187.204.221.238.255
    """
    texto = texto.strip()
    if not texto:
        raise ErroOid("OID vazio")

    if texto[0].isdigit() or texto[0] == ".":
        partes = texto.strip(".").split(".")
        try:
            oid = tuple(int(p) for p in partes)
        except ValueError:
            raise ErroOid(f"OID inválido: {texto!r} (use apenas números separados por ponto)") from None
        if len(oid) < 2 or oid[0] > 2 or any(p < 0 for p in oid):
            raise ErroOid(f"OID inválido: {texto!r}")
        return oid

    nome, _, sufixo = texto.partition(".")
    obj = POR_NOME.get(nome.lower())
    if obj is None:
        raise ErroOid(f"Objeto desconhecido: {nome!r}")

    if not obj.eh_coluna:
        if sufixo == "":
            return obj.oid + (0,)
        try:
            return obj.oid + tuple(int(p) for p in sufixo.split("."))
        except ValueError:
            raise ErroOid(f"Índice inválido: {sufixo!r} (escalares usam a instância .0)") from None

    if not sufixo:
        indices = ", ".join(n for _, _, n in _LINHA.getIndexNames())
        raise ErroOid(f"{obj.nome} é coluna da tabela: informe o índice ({indices}), "
                       f"ex.: {obj.nome}.aa:bb:cc:dd:ee:ff")
    return obj.oid + _indice_de_texto(sufixo)


def formatar(obj: ObjetoMib, valor) -> str:
    """Valor (do agente ou digitado) em texto, segundo o SYNTAX, o DISPLAY-HINT e as UNITS."""
    try:
        v = obj.sintaxe.clone(valor)
    except Exception:
        return valor.prettyPrint() if hasattr(valor, "prettyPrint") else str(valor)
    if obj.enum:
        n = int(v)
        return f"{obj.enum.get(n, '?')}({n})"
    texto = v.prettyPrint()
    return f"{texto} {obj.unidade}" if obj.unidade else texto


def valor_snmp(obj: ObjetoMib, valor):
    """Objeto pysnmp do tipo exato da MIB, pronto para o SET."""
    return obj.sintaxe.clone(valor)


def _validar_rede(obj: ObjetoMib, texto: str):
    try:
        rede = ipaddress.ip_network(texto, strict=False)
    except ValueError:
        raise ErroValidacao(f"{texto!r} não é uma rede válida ({obj.resumo})") from None
    if rede.version != 4 or "/" not in texto:
        raise ErroValidacao(f"Informe uma rede IPv4 com máscara ({obj.resumo})")


REGRAS_EXTRAS = {"scannerNetwork": _validar_rede}


def validar(obj: ObjetoMib, texto: str):
    """Converte o texto digitado e o valida contra o SYNTAX da MIB. Devolve int ou str."""
    texto = texto.strip()

    if obj.tipo in TIPOS_INTEIROS:
        por_nome = {v.lower(): k for k, v in obj.enum.items()}
        if texto.lower() in por_nome:
            valor = por_nome[texto.lower()]
        else:
            try:
                valor = int(texto)
            except ValueError:
                raise ErroValidacao(f"{obj.nome} espera um número inteiro"
                                      + (f" ou um nome ({obj.restricoes})" if obj.enum else "")) from None
    elif obj.tipo == "IpAddress":
        try:
            valor = str(ipaddress.IPv4Address(texto))
        except ValueError:
            raise ErroValidacao(f"{texto!r} não é um endereço IPv4 válido") from None
    elif obj.tipo == "DisplayString":
        try:
            texto.encode("ascii")
        except UnicodeEncodeError:
            raise ErroValidacao("DisplayString aceita apenas caracteres ASCII") from None
        valor = texto
    else:
        valor = texto

    try:
        obj.sintaxe.clone(valor)
    except Exception:
        if obj.enum:
            raise ErroValidacao(f"Valor {valor} fora do permitido para {obj.nome} ({obj.restricoes})") from None
        if obj.tamanho:
            a, b = obj.tamanho
            raise ErroValidacao(f"Tamanho {len(str(valor))} fora do permitido para {obj.nome} "
                                  f"({a}..{b} caracteres)") from None
        if obj.faixa:
            raise ErroValidacao(f"Valor {valor} fora da faixa {obj.restricoes}") from None
        raise ErroValidacao(f"{texto!r} não é um valor válido para {obj.tipo}") from None

    if obj.nome in REGRAS_EXTRAS:
        REGRAS_EXTRAS[obj.nome](obj, texto)
    return valor
