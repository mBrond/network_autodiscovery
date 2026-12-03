# Gerente SNMP para a SNMP-SCANNER-MIB (Trabalho 4)

Aplicação de gerenciamento de redes que consulta e altera, por **SNMPv2c**, as informações publicadas pelo agente SNMP do Trabalho 3, um scanner de rede baseado em ARP. O usuário escolhe operações num menu de terminal e nunca precisa montar requisições SNMP manualmente.

O repositório contém o **gerente** (`gerente/`), o **agente** que ele gerencia e a **MIB** usada pelos dois.

## Visão geral

```
 ┌──────────────┐  GET / GETBULK / SET   ┌───────────────────────────┐
 │   Gerente    │ ─────── UDP 1161 ────► │          Agente           │
 │ (gerente/)   │ ◄────── respostas ──── │  (snmp-agent.py)          │
 └──────┬───────┘   comunidade public    │   ├─ MIB instrumentada    │
        │                                │   └─ Scanner (ARP/scapy)  │
        │ lê                             └─────────────┬─────────────┘
        ▼                                              │ varre a cada ~4 s
 mibs/SNMP-SCANNER-MIB.mib  ◄── mesmo contrato ──┘     ▼
                                                 rede local (ARP)
```

- O **agente** varre a sub-rede com ARP a cada ~4 segundos e publica a configuração do scanner e a tabela de dispositivos descobertos na `SNMP-SCANNER-MIB`, sob `experimental 99` (`1.3.6.1.3.99`).
- O **gerente** carrega a mesma MIB, consulta o agente com GET e GETBULK, altera os objetos graváveis com SET e mostra cada requisição SNMP enviada e o resultado recebido.

## Requisitos do trabalho

| Critério (peso) | Como o gerente atende |
|---|---|
| Consulta de todas as informações suportadas pelo agente (30%) | Lê os 5 escalares de `scannerConfig` e a `scannerResultTable` inteira, formatados: enums por nome (`on(2)`, `router(2)`), MAC como `aa:bb:cc:dd:ee:ff`, unidades (`5000 milliseconds`) e a `DESCRIPTION` de cada objeto. Também faz GET de qualquer instância por OID ou nome e WALK da MIB inteira. |
| Alteração correta dos objetos que permitem escrita (30%) | Altera os dois objetos `read-write` da MIB, `scannerNetwork` e `scannerClearHistory`, validando tipo e restrições da MIB **antes** do envio e usando no SET o tipo exato definido na MIB. |
| Interface e facilidade de utilização (20%) | Menu interativo no terminal, com tabelas, cores por status, monitoramento automático e um indicador de cada requisição SNMP. |
| Tratamento de erros e robustez (10%) | Agente indisponível (timeout), OID mal formado ou desconhecido, `noSuchObject`/`noSuchInstance`, escrita em objeto somente leitura (bloqueio local e `notWritable` do agente), valor fora do tipo ou faixa (`wrongValue`) e demais códigos de erro SNMP. |
| Documentação e demonstração (10%) | Este README: instalação, configuração, utilização, erros e um [roteiro de demonstração](#demonstração). |

Requisitos gerais: a linguagem é Python 3.10+, e toda a comunicação com o agente usa SNMPv2c (GET, GETBULK e SET).

## Estrutura do repositório

| Caminho | Conteúdo |
|---|---|
| [`gerente/gerente.py`](gerente/gerente.py) | Interface do gerente: menu, tabelas, leitura do teclado e exibição de erros. |
| [`gerente/snmp_client.py`](gerente/snmp_client.py) | Comunicação SNMP do gerente: GET, SET e WALK (GETBULK) com pysnmp; conversão de erros SNMP em mensagens em português. |
| [`gerente/mib.py`](gerente/mib.py) | Carrega a MIB e extrai dela objetos, tipos, acessos, restrições, descrições, `INDEX` e `DISPLAY-HINT`; converte nomes e índices em OIDs, formata e valida os valores. |
| [`gerente/requirements.txt`](gerente/requirements.txt) | Dependências do gerente. |
| [`mibs/SNMP-SCANNER-MIB.mib`](mibs/SNMP-SCANNER-MIB.mib) | A MIB (SMIv2), usada pelo agente e pelo gerente. |
| [`snmp-agent.py`](snmp-agent.py) | Agente SNMP: publica a MIB e responde às requisições. |
| [`scanner.py`](scanner.py), [`device.py`](device.py), [`oui.py`](oui.py), [`oui.csv`](oui.csv) | Scanner ARP usado pelo agente: varredura, histórico, status e fabricante (base OUI). |
| [`main.py`](main.py) | Scanner sozinho, sem SNMP (Trabalho 1). |

## Instalação

Funciona no **Linux** e no **Windows**, com Python 3.10 ou superior (testado com 3.12 no Linux e 3.14 no Windows).

### 1. Dependências

Na raiz do projeto:

```bash
pip install -r gerente/requirements.txt scapy
```

Isso instala `pysnmp==7.1.32` e `pysnmp-pysmi==6.0.1`, usados pelo agente e pelo gerente, e o `scapy`, usado pela varredura ARP do agente.

No **Windows**, instale também o [Npcap](https://npcap.com/#download), mantendo marcada a opção *"WinPcap API-compatible Mode"*. O scapy precisa dele para enviar os pacotes ARP.

### 2. Compilar a MIB para o agente

O agente carrega a MIB já compilada pelo `mibdump`. Na raiz do projeto:

**Linux** (ou Git Bash no Windows, trocando `realpath ./mibs` por `pwd -W` + `/mibs`):

```bash
mibdump --mib-source="file://$(realpath ./mibs)" \
  --destination-format=pysnmp \
  --destination-directory="$HOME/.pysnmp/mibs" \
  --rebuild SNMP-SCANNER-MIB
```

**Windows (PowerShell):**

```powershell
mibdump --mib-source="$PWD\mibs" --destination-format=pysnmp --destination-directory="$HOME\.pysnmp\mibs" --rebuild SNMP-SCANNER-MIB
```

O gerente não precisa desse passo: ele compila a MIB sozinho na primeira execução (veja [A MIB no gerente](#a-mib-no-gerente)).

## Execução

Use dois terminais, ambos na raiz do projeto.

### Terminal 1: agente

Configure a sub-rede inicial em `snmp-agent.py` (linha `Scanner(ip_rede="192.168.0.0/24")`). Ela também pode ser trocada depois pelo gerente.

**Linux** (a varredura ARP exige root):

```bash
sudo python snmp-agent.py
```

Com as dependências num ambiente virtual, use o Python dele com o sudo, por exemplo `sudo ./venv/bin/python snmp-agent.py`. A MIB compilada é procurada tanto em `~/.pysnmp/mibs` do root quanto na do usuário que executou o `sudo`.

**Windows** (PowerShell; abra como administrador se o Npcap foi instalado com acesso restrito a administradores):

```powershell
python snmp-agent.py
```

O agente escuta em `127.0.0.1:1161`, comunidade `public`. A interface de rede da varredura é escolhida pela tabela de rotas do sistema, ou seja, a interface pela qual a sub-rede configurada é alcançada.

![Inicialização do agente](images/image-9.png)

### Terminal 2: gerente

```bash
python gerente/gerente.py
```

Por padrão o gerente fala com `127.0.0.1:1161`, comunidade `public`, os mesmos valores do agente.

### Opções de linha de comando do gerente

| Opção | Padrão | Função |
|---|---|---|
| `--host` | `127.0.0.1` | Endereço do agente. |
| `--porta` | `1161` | Porta UDP do agente. |
| `--comunidade` | `public` | Comunidade SNMPv2c. |
| `--timeout` | `2` | Tempo de espera por resposta, em segundos. |
| `--tentativas` | `1` | Novas tentativas após um timeout. |
| `--mibs` | `mibs/` do projeto | Pasta com o arquivo `SNMP-SCANNER-MIB.mib`. |
| `--sem-indicador` | desligado | Esconde as linhas `[SNMP]` com cada requisição. |

Exemplo:

```bash
python gerente/gerente.py --host 127.0.0.1 --porta 1161 --comunidade public --timeout 2 --tentativas 1
```

Host, porta, comunidade e timeout também podem ser trocados durante o uso, pela opção `c` do menu.

## Utilização

```
Gerente SNMP (SNMP-SCANNER-MIB)   agente 127.0.0.1:1161, comunidade 'public', SNMPv2c
  1) Ver configuração do scanner
  2) Ver tabela de dispositivos
  3) Monitorar (atualização automática)
  4) Alterar sub-rede monitorada (scannerNetwork)
  5) Limpar histórico de dispositivos (scannerClearHistory)
  6) Consultar por OID ou nome (GET)
  7) Escrita avançada por OID (SET)
  8) Percorrer toda a MIB (WALK/GETBULK)
  c) Configurar conexão
  0) Sair
```

| Opção | Operação SNMP | O que faz |
|---|---|---|
| 1 | GET | Lê os escalares da MIB e mostra objeto, tipo, valor, acesso e a `DESCRIPTION` de cada um. |
| 2 | GETBULK | Lê a tabela de dispositivos (MAC, IP, fabricante, tipo, status, contagem regressiva e hora da descoberta), com o status colorido e um resumo `off`/`on`/`returned`. |
| 3 | GET + GETBULK | Repete as opções 1 e 2 a cada N segundos, para acompanhar as mudanças na rede. `Ctrl+C` volta ao menu. |
| 4 | SET | Troca a sub-rede varrida pelo agente. Aceita só rede IPv4 com máscara, ex.: `192.168.15.0/24`. |
| 5 | SET | Escreve `clear(1)` em `scannerClearHistory`, após confirmação, e mostra a nova contagem de dispositivos. |
| 6 | GET | Consulta qualquer instância: OID numérico (`1.3.6.1.3.99.1.2.0`), nome (`scannerNetwork`) ou coluna + MAC (`scannerIpAddress.aa:bb:cc:dd:ee:ff`). |
| 7 | SET | Envia SET para qualquer OID. Objetos da MIB usam o tipo da MIB e são validados; objetos somente leitura são enviados assim mesmo, para mostrar a resposta `notWritable` do agente. Para OIDs fora da MIB, o usuário escolhe o tipo (`i`, `u`, `s`, `a`, como no `snmpset`). |
| 8 | GETBULK | Percorre toda a subárvore `1.3.6.1.3.99`. |

Exemplo da opção 1:

```
[*] Configuração do scanner (scannerConfig)
========================================================================
 OBJETO                | TIPO          | VALOR             | ACESSO
========================================================================
 scannerTimeout.0      | Integer32     | 5000 milliseconds | read-only
 scannerNetwork.0      | DisplayString | 192.168.0.0/24    | read-write
 scannerGateway.0      | IpAddress     | 192.168.15.1      | read-only
 scannerDeviceCount.0  | Gauge32       | 0                 | read-only
 scannerClearHistory.0 | Integer32     | idle(2)           | read-write
========================================================================
```

### Indicador das requisições SNMP

Cada operação mostra, em cinza, a requisição enviada (`→`) e o resultado recebido (`←`), com o tempo de resposta:

```
[SNMP] → SET 127.0.0.1:1161 (v2c, comunidade 'public') scannerNetwork.0 = '192.168.15.0/24' (DisplayString)
[SNMP] ← SET aceito em 3 ms
[SNMP] → GETBULK 127.0.0.1:1161 (v2c, comunidade 'public') scannerResultEntry (non-repeaters=0, max-repetitions=25)
[SNMP] ← 7 variável(is) em 1 resposta(s) em 158 ms
[SNMP] → SET 127.0.0.1:1161 (v2c, comunidade 'public') scannerTimeout.0 = '1000' (Integer32)
[SNMP] ← resposta com erro notWritable em 2 ms
[SNMP] → GET 127.0.0.1:1999 (v2c, comunidade 'public') scannerTimeout.0, scannerNetwork.0, … (5 OIDs)
[SNMP] ← sem resposta após 2.3 s
```

Valores recusados pela validação local não geram indicador, porque nenhuma requisição chega a ser enviada. Para esconder essas linhas, use `--sem-indicador`.

### Validação antes da escrita

O gerente confere cada valor contra a definição da MIB antes de enviar o SET:

| Objeto | Regras |
|---|---|
| `scannerNetwork` | `DisplayString` ASCII com até 64 caracteres (`SIZE (0..64)`) e uma rede IPv4 válida no formato `REDE/MÁSCARA`. |
| `scannerClearHistory` | Valor do enum: `1`/`clear` ou `2`/`idle`. |

Essa validação evita uma viagem inútil ao agente, que responderia `wrongValue` a um valor fora do enum, e também o protege: o agente aceita qualquer texto em `scannerNetwork`, e um texto que não seja uma rede faz o scanner parar de varrer.

## Tratamento de erros

| Situação | Mensagem do gerente |
|---|---|
| Agente parado ou porta errada | `[-] Agente indisponível: O agente em 127.0.0.1:1999 não respondeu (timeout de 1.0s, ...)` |
| OID mal formado | `[-] OID inválido: '1.3.x' (use apenas números separados por ponto)` |
| Nome desconhecido | `[-] Objeto desconhecido: 'scannerFoo'` |
| OID inexistente no agente | `[!] 1.3.6.1.3.99.1.9.0: noSuchObject: objeto não existe no agente` |
| Instância inexistente | `[!] scannerIpAddress.aa:bb:cc:dd:ee:ff: noSuchInstance: a instância não existe` |
| Escrita em objeto somente leitura (opção 7) | `[-] O agente recusou a operação em scannerTimeout.0: notWritable (o objeto não permite escrita)` |
| Valor fora do enum | `[-] Valor recusado antes do envio: Valor 3 fora do permitido para scannerClearHistory (1=clear, 2=idle)` |
| Sub-rede inválida | `[-] Valor recusado antes do envio: 'abc' não é uma rede válida (...)` |
| MIB não encontrada | `[-] Não foi possível carregar a SNMP-SCANNER-MIB: ...; informe a pasta da MIB com --mibs` |

Com SNMPv2c, uma comunidade errada não gera resposta de erro: o agente descarta o pedido, e o gerente informa *timeout*. `Ctrl+C` e o fim da entrada também são tratados, sem encerrar o gerente com erro.

## A MIB SNMP-SCANNER-MIB

Definida em SMIv2, sob `experimental 99`.

| Objeto | OID | Tipo | Acesso | Conteúdo |
|---|---|---|---|---|
| `scannerTimeout` | `1.3.6.1.3.99.1.1` | `Integer32 (1..2147483647)`, em ms | read-only | Tempo de espera das respostas ARP (5000). |
| `scannerNetwork` | `1.3.6.1.3.99.1.2` | `DisplayString (SIZE (0..64))` | **read-write** | Sub-rede varrida, no formato `REDE/MÁSCARA`. |
| `scannerGateway` | `1.3.6.1.3.99.1.3` | `IpAddress` | read-only | Gateway padrão, usado para classificar o roteador. |
| `scannerDeviceCount` | `1.3.6.1.3.99.1.4` | `Gauge32` | read-only | Dispositivos no histórico (online e offline). |
| `scannerClearHistory` | `1.3.6.1.3.99.1.5` | `INTEGER { clear(1), idle(2) }` | **read-write** | Escrever `clear(1)` limpa o histórico; a leitura sempre retorna `idle(2)`. |
| `scannerResultTable` | `1.3.6.1.3.99.2` | tabela, `INDEX { scannerMacAddress }` | | Uma linha por dispositivo descoberto. |
| `scannerMacAddress` | `...2.1.1` | `MacAddress` | read-only | MAC do dispositivo, também índice da linha. |
| `scannerIpAddress` | `...2.1.2` | `IpAddress` | read-only | Último IP conhecido. |
| `scannerManufacturer` | `...2.1.3` | `DisplayString (SIZE (0..255))` | read-only | Fabricante, pela base OUI. |
| `scannerDeviceType` | `...2.1.4` | `INTEGER { host(1), router(2) }` | read-only | `router` se o IP era o gateway na descoberta. |
| `scannerDeviceStatus` | `...2.1.5` | `INTEGER { off(1), on(2), returned(3) }` | read-only | Estado do dispositivo. |
| `scannerReturnCountdown` | `...2.1.6` | `Integer32 (0..3)` | read-only | Varreduras restantes para `returned` voltar a `on`. |
| `scannerDiscoveryTime` | `...2.1.7` | `DisplayString (SIZE (19))` | read-only | Data e hora da primeira descoberta (`AAAA-MM-DD HH:MM:SS`). |

Como `MacAddress` tem tamanho fixo, o índice da tabela são os 6 octetos do MAC, sem prefixo de tamanho: `scannerIpAddress.aa:bb:cc:dd:ee:ff` corresponde a `1.3.6.1.3.99.2.1.2.170.187.204.221.238.255`.

Como o SMIv2 não tem acesso `write-only`, `scannerClearHistory` é `read-write` e devolve `idle(2)` nas leituras. A resposta ao SET ecoa o valor escrito (`clear(1)`), como pede a RFC 3416.

### A MIB no gerente

Como um gerente SNMP real, o gerente lê a MIB e tira dela tudo o que sabe sobre os objetos. Não é preciso rodar o `mibdump` para ele:

- Na primeira execução, o pysmi compila `mibs/SNMP-SCANNER-MIB.mib`, incluindo as `DESCRIPTION`s, e guarda o resultado em `~/.pysnmp/gerente-mibs`.
- Nas execuções seguintes, a versão em cache é usada. Ela só é recompilada se o arquivo `.mib` mudar.
- Sem o pysmi, ou com a MIB em outra pasta, o gerente usa uma versão já compilada: primeiro a sua, depois a do agente em `~/.pysnmp/mibs`, que não tem as descrições.

A primeira linha da tela informa de onde a MIB foi carregada:

```
MIB carregada: ...\mibs\SNMP-SCANNER-MIB.mib (compilação em cache)
```

| Da MIB | Uso no gerente |
|---|---|
| `OBJECT-TYPE`: nome, OID, `SYNTAX`, `MAX-ACCESS`, `UNITS` | Objetos consultados, tipo exibido, bloqueio de escrita, unidade do valor. |
| `DESCRIPTION` | Descrição dos objetos (opção 1), dica ao alterar a sub-rede, títulos e mensagens. |
| Restrições do `SYNTAX`: enum, faixa, `SIZE` | Validação antes do SET e textos como `1=clear, 2=idle` ou `tamanho 0..64`. |
| `MODULE-IDENTITY`, tabela e linha (`INDEX`) | Raiz do WALK, colunas da tabela (na ordem dos OIDs) e conversão do índice da tabela. |
| `DISPLAY-HINT` das textual conventions (`MacAddress`, `DisplayString`) | Formatação dos valores recebidos. |
| Tipo exato do objeto | Codificação do valor no SET (o indicador mostra, por exemplo, `(DisplayString)`). |

Ficam no código só o que a MIB não descreve de forma processável: a regra de que `scannerNetwork` deve ser uma rede IPv4 com máscara (escrita apenas na `DESCRIPTION`), as cores por status e os textos do menu.

## O agente

O agente (`snmp-agent.py`) combina o scanner ARP com a instrumentação da MIB no pysnmp:

- **Varredura:** a cada ~4 segundos, envia ARP para toda a sub-rede. Dispositivo novo entra como `on`; se deixa de responder, vira `off`; quando volta, fica `returned` por 3 varreduras antes de voltar a `on`.
- **Publicação:** cada escalar tem um *getter* que lê o valor do scanner no momento da consulta. Cada dispositivo novo vira uma linha da tabela, indexada pelo MAC.
- **Escrita:** SET em `scannerNetwork` troca a sub-rede varrida (e a interface e o gateway correspondentes); SET `clear(1)` em `scannerClearHistory` apaga o histórico e as linhas da tabela. Valores fora do tipo ou do enum recebem `wrongValue`, e objetos somente leitura recebem `notWritable`.

| Objeto | Origem dos dados |
|---|---|
| `scannerTimeout` | Valor constante de 5000 ms, usado na varredura ARP. |
| `scannerNetwork` | `Scanner.ip_rede`, sub-rede monitorada. |
| `scannerGateway` | `Scanner.gateway`, gateway padrão da interface usada. |
| `scannerDeviceCount` | Quantidade de registros em `Scanner.historico_dispositivos`. |
| `scannerClearHistory` | Operação que limpa o histórico de dispositivos. |
| `scannerMacAddress` | `Device.mac`, também usado como índice da tabela. |
| `scannerIpAddress` | `Device.ip`, último endereço IP conhecido. |
| `scannerManufacturer` | `Device.fabricante`, obtido pela base OUI. |
| `scannerDeviceType` | `Device.tipo`, classificado como host ou router. |
| `scannerDeviceStatus` | `Device.status`, convertido para off, on ou returned. |
| `scannerReturnCountdown` | `Device.status`, limitado ao intervalo de 0 a 3. |
| `scannerDiscoveryTime` | `Device.descoberta`, data e hora da primeira descoberta. |

Qualquer cliente SNMP também conversa com o agente, por exemplo o net-snmp:

```bash
snmpwalk -v2c -c public 127.0.0.1:1161 1.3.6.1.3.99
snmpset -v2c -c public 127.0.0.1:1161 1.3.6.1.3.99.1.5.0 i 1
```

## Organização do código do gerente

- **`gerente.py`** é a interface. Cada opção do menu é uma função, e as falhas chegam como exceções com a mensagem pronta para exibir.
- **`snmp_client.py`** mantém um único event loop do pysnmp (hlapi asyncio) e expõe `get`, `walk` e `set` síncronos. Cada operação avisa o indicador, envia a requisição e converte timeout, erros do PDU (`error-status`) e erros por variável em exceções ou valores marcados.
- **`mib.py`** carrega a MIB e transforma cada objeto num `ObjetoMib` (nome, OID, tipo, acesso, descrição, enum, unidade, faixa, tamanho e a sintaxe do pysnmp), usado pelas outras camadas para converter, formatar e validar.

O código segue o padrão do agente: nomes em português (`ObjetoMib`, `buscar_objeto`, `converter_oid`, `validar`), classes simples com `__init__` (como `Device` e `Scanner`), type hints nas assinaturas, mensagens com os prefixos `[+]`, `[-]`, `[!]` e `[*]` e tabelas no formato do relatório do agente. Ficam em inglês os nomes do protocolo e da biblioteca: `get`, `set` e `walk`, e os métodos e atributos do pysnmp.

## Demonstração

1. Inicie o agente no terminal 1 e o gerente no terminal 2.
2. **Opção 1:** mostre a configuração, os tipos e as descrições vindas da MIB.
3. **Opção 4:** troque a sub-rede para a rede da sala; depois de alguns segundos, a **opção 2** mostra os dispositivos encontrados.
4. **Opção 3:** desligue o Wi-Fi de um celular e veja o status mudar para `off` e depois `returned` → `on`.
5. **Opção 5:** limpe o histórico; a contagem cai para 0 e volta a subir nas próximas varreduras.
6. **Erros:**
   - opção 7 com `scannerTimeout` e valor `1000`: `notWritable` do agente;
   - opção 7 com `scannerClearHistory` e valor `3`: recusado antes do envio;
   - opção 6 com `1.3.6.1.3.99.1.9.0`: `noSuchObject`;
   - opção `c` com a porta `1999`: agente indisponível.

### Limitação conhecida

Em algumas redes Wi-Fi, o driver ou o roteador marca as respostas ARP com etiqueta 802.1Q (VLAN). O `srp` do scapy descarta essas respostas, e a tabela mostra só o próprio computador. Numa rede cabeada, ou em redes sem essa marcação, a varredura funciona normalmente.

## Grupo

- Ramon Studier Feiteiro
- Miguel Brondani
