# 06 — Guia de Referência dos Parâmetros do Medusa 2.3

Este guia reúne e explica os principais parâmetros da linha de comando do **Medusa 2.3**, com foco em compreensão técnica de arquitetura modular, controle de concorrência, registro de evidências e prevenção de erros de configuração durante auditorias educacionais em laboratório isolado.

---

## 1. Objetivo

Documentar o significado técnico de cada opção de linha de comando do Medusa 2.3, distinguindo parâmetros de identificação de alvo, controle de credenciais de teste, seleção de módulos, ajuste de *threads*, registro em arquivo e opções de consulta de ajuda.

---

## 2. Ferramentas

- **Medusa 2.3** (instalado no Kali Linux do laboratório virtual).
- **Documentação interna da ferramenta** (`medusa -h`, `medusa -d`, `medusa -q`).

---

## 3. Pré-requisitos

1. Verificar a versão instalada localmente no Kali Linux (`medusa -V`).
2. Confirmar que qualquer uso prático ocorra exclusivamente na rede *Host-Only* do laboratório após validação prévia de escopo.

---

## 4. Procedimento de Consulta de Módulos e Opções

Antes de planejar qualquer auditoria de autenticação em laboratório, o analista deve consultar a própria documentação embutida do Medusa 2.3 para confirmar os módulos disponíveis e os subparâmetros aceitos por cada protocolo:

1. Verificar a versão instalada e os caminhos de módulos.
2. Listar todos os módulos compilados disponíveis na instalação local.
3. Inspecionar as opções específicas (`-m`) suportadas por cada módulo de interesse (`ftp`, `http`, `web-form`, `smbnt`).

---

## 5. Comandos Documentados (Consulta e Sintaxe Geral)

> [!NOTE]
> Os comandos abaixo são de consulta da documentação interna do Medusa e sintaxe abstrata de referência.

```bash
# Exibir versão instalada do Medusa
medusa -V

# Listar todos os módulos disponíveis na instalação local
medusa -d

# Consultar opções específicas (-m) de cada módulo suportado
medusa -M ftp -q
medusa -M http -q
medusa -M web-form -q
medusa -M smbnt -q

# Forma sintática geral do Medusa 2.3
# medusa [-h <host> | -H <arquivo_hosts>] [-u <usuario> | -U <arquivo_usuarios>] \
#        [-p <senha> | -P <arquivo_senhas> | -C <arquivo_combinado>] \
#        -M <modulo> [-m <chave:valor>] [-t <threads_login>] [-T <threads_host>] \
#        [-n <porta>] [-s] [-f | -F] [-v <nivel>] [-O <arquivo_log>]
```

---

## 6. Explicação Detalhada dos Parâmetros

### 6.1 Definição de Alvo e Transporte
| Parâmetro | Tipo | Descrição Técnica |
| :--- | :--- | :--- |
| `-h <host>` | Único | Define um único endereço IP ou hostname do alvo autorizado. |
| `-H <arquivo>` | Arquivo | Lê uma lista de hosts (um por linha) para testes distribuídos em laboratório. |
| `-n <porta>` | Inteiro | Substitui a porta TCP padrão do protocolo (útil quando FTP/HTTP/SMB rodam em portas não convencionais). |
| `-s` | *Flag* | Habilita encapsulamento SSL/TLS na conexão (ex.: HTTPS ou FTPS). |
| `-4` / `-6` | *Flag* | Força resolução e conexão via IPv4 ou IPv6, respectivamente. |

### 6.2 Entrada de Contas e Credenciais de Teste
| Parâmetro | Tipo | Descrição Técnica |
| :--- | :--- | :--- |
| `-u <usuario>` | Único | Especifica um único nome de conta para o teste. |
| `-U <arquivo>` | Arquivo | Fornece uma lista de nomes de conta (um por linha). |
| `-p <senha>` | Único | Define uma única entrada de teste — comum em auditorias horizontais (*password spraying* controlado). |
| `-P <arquivo>` | Arquivo | Fornece uma lista sintética de laboratório (uma entrada por linha). |
| `-C <arquivo>` | Arquivo | Arquivo combinado no formato `host:usuario:senha`, permitindo testar combinações específicas sem produto cartesiano. |
| `-e <n\|s\|ns>` | Opção | Adiciona verificações extras: `n` (entrada vazia) e/ou `s` (igual ao nome de usuário). |

### 6.3 Módulos e Subopções de Protocolo
| Parâmetro | Tipo | Descrição Técnica |
| :--- | :--- | :--- |
| `-M <modulo>` | Nome | Seleciona o módulo de protocolo a utilizar (ex.: `ftp`, `http`, `web-form`, `smbnt`). |
| `-m <param>` | Chave/Valor | Passa argumentos específicos do módulo escolhido. Pode ser repetido várias vezes na mesma linha. |
| `-d` | Consulta | Lista todos os módulos disponíveis no sistema e encerra sem tráfego de rede. |
| `-q` | Consulta | Exibe a documentação das opções específicas (`-m`) do módulo informado em `-M` e encerra. |

### 6.4 Concorrência, Controle de Fluxo e Estabilidade
| Parâmetro | Tipo | Descrição Técnica |
| :--- | :--- | :--- |
| `-t <num>` | Inteiro | Número de *threads* simultâneas de verificação por host. Valores baixos (ex.: `1` a `4`) reduzem falhas de conexão e falsos negativos em serviços com limite de conexões. |
| `-T <num>` | Inteiro | Número máximo de hosts testados simultaneamente quando `-H` é usado. |
| `-L` | *Flag* | Altera o modo de paralelização para testar um usuário por *thread* (comportamento relevante para avaliar impacto de bloqueio de conta). |
| `-f` | *Flag* | Interrompe a execução para o host atual assim que o primeiro resultado positivo for reportado. |
| `-F` | *Flag* | Interrompe a execução globalmente (todos os hosts) após o primeiro resultado positivo. |
| `-r <seg>` | Inteiro | Intervalo de espera (em segundos) entre tentativas de reconexão após falha de socket. |
| `-R <num>` | Inteiro | Número máximo de novas tentativas em caso de erro de rede temporário. |
| `-w <seg>` | Inteiro | Tempo de espera (*sleep*) antes de iniciar ou entre pacotes conforme suporte do módulo. |

### 6.5 Diagnóstico e Registro de Logs
| Parâmetro | Tipo | Descrição Técnica |
| :--- | :--- | :--- |
| `-O <arquivo>` | Arquivo | Grava a saída em arquivo de log local (essencial para auditoria reproduzível e análise posterior com `scripts/log_analyzer.py`). |
| `-v <0-6>` | Inteiro | Controla o nível de verbosidade no terminal (de `0` mínimo até `6` depuração detalhada). |
| `-e` / `-b` | *Flag* | `-b` suprime o banner de inicialização do Medusa na saída. |

---

## 7. Resultado Observado (Inspeção de Módulos)

Ao consultar `medusa -d` no Kali Linux com Medusa 2.3, são listados os módulos compilados disponíveis (entre eles `ftp.mod`, `http.mod`, `web-form.mod` e `smbnt.mod`). A inspeção com `-q` confirma os nomes exatos das subopções `-m` esperadas por cada protocolo, evitando erros de sintaxe causados por diferenças entre versões antigas e a 2.3.

---

## 8. Evidências

Exemplo sanitizado da estrutura de consulta local:

```text
Medusa v2.3 [http://www.foofus.net] (C) JoMo-Kun / Foofus Networks
Available modules in "." :
  + ftp.mod : Brute force module for FTP/FTPS sessions : version 2.1
  + http.mod : Brute force module for HTTP : version 2.1
  + smbnt.mod : Brute force module for SMB (LM/NTLM/LMv2/NTLMv2) sessions : version 2.1
  + web-form.mod : Brute force module for Web Forms : version 2.1
```

---

## 9. Análise Técnica

1. **Arquitetura baseada em *threads*:** diferentemente de ferramentas orientadas a processos, o Medusa utiliza *POSIX threads*, oferecendo baixo consumo de memória, mas exigindo calibração cuidadosa de `-t` para não exceder `max_clients` ou limites por IP do servidor alvo.
2. **Impacto de `-f` e `-O` na rastreabilidade:** encerrar imediatamente no primeiro achado (`-f`) e registrar toda a execução (`-O`) evita ruído excessivo nos servidores do laboratório e garante trilha auditável para revisão posterior.
3. **Diferença entre `http` e `web-form`:** o módulo `http` destina-se principalmente à autenticação no nível do protocolo (Basic, Digest, NTLM), enquanto o módulo `web-form` interage com formulários HTML — sendo a escolha conceitual correta ao estudar páginas de login como o DVWA, ainda que com limitações frente a tokens anti-CSRF dinâmicos.

---

## 10. Limitações

- Subopções `-m` variam entre versões do Medusa; tutoriais antigos frequentemente exibem parâmetros incompatíveis com a versão 2.3.
- O Medusa não interpreta JavaScript, fluxos OAuth/OIDC complexos, desafios CAPTCHA ou tokens anti-CSRF que mudam a cada requisição HTTP.
- Saídas marcadas como `[SUCCESS]` dependem de regras heurísticas do módulo (como comparação de strings em respostas HTTP ou códigos de retorno SMB) e **não substituem validação independente**.

---

## 11. Recomendações Defensivas

- **Monitorar padrões de concorrência:** ferramentas multithread como o Medusa geram múltiplas tentativas de autenticação em janelas curtas; configurar limites por IP (`rate limiting` e `Fail2ban`) reduz drasticamente a eficácia desse comportamento.
- **Proteger formulários web contra automação simples:** implementar tokens anti-CSRF renovados por requisição, atraso exponencial e controles de detecção de anomalia torna módulos estáticos de formulário ineficazes.
- **Auditar logs de autenticação continuamente:** a correlação de falhas consecutivas vindas de uma mesma origem permite detecção rápida tanto em cenários verticais (`-P`) quanto horizontais (`-U` + `-p`).
