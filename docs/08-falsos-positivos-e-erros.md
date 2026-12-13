# 08 — Identificação de Falsos Positivos e Erros de Configuração

Em auditorias de autenticação, confiar cegamente no status `[SUCCESS]` de uma ferramenta automatizada é uma das causas mais comuns de relatórios incorretos. Este documento cataloga os principais **falsos positivos**, **falsos negativos** e **erros de configuração** observados com Medusa 2.3, FTP, DVWA e SMB.

---

## 1. Objetivo

Capacitar o analista a diagnosticar rapidamente discrepâncias nos resultados de auditoria de autenticação, distinguindo vulnerabilidades reais de artefatos de protocolo, configurações incorretas de módulo ou limitações do ambiente virtual.

---

## 2. Ferramentas

- **Medusa 2.3** (saídas de erro e depuração controlada).
- **Clientes nativos (`ftp`, `smbclient`, `curl`)** para contraprova manual.
- **Utilitários de inspeção de arquivo (`file`, `dos2unix`, `head`)** para diagnóstico de wordlists.
- **`scripts/log_analyzer.py`** para detecção automatizada de indicadores de falsos positivos e erros em logs.

---

## 3. Pré-requisitos

1. Ter salvo as saídas das execuções de laboratório com `-O` (Medusa) e `-oN` (Nmap) em `logs/raw/`.
2. Conhecer os códigos de resposta esperados de cada protocolo (`FTP 230/530`, `HTTP 200/302/401/403`, `SMB NT_STATUS_*`).

---

## 4. Procedimento de Diagnóstico

1. **Inspecionar erros de conectividade e socket:** verificar se o log contém mensagens `[ERROR]`, timeouts ou quedas abruptas de conexão antes de interpretar a ausência de achados como "sistema seguro".
2. **Verificar indicadores de falsos positivos:** desconfiar imediatamente se **múltiplas entradas distintas retornam `[SUCCESS]` para a mesma conta** ou se **todas as contas retornam sucesso simultaneamente**.
3. **Executar contraprova independente:** testar manualmente em cliente nativo (`ftp`, `smbclient`, navegador) uma entrada supostamente válida e uma entrada propositalmente inválida para confirmar se o servidor diferencia ambas.
4. **Validar integridade dos arquivos de entrada:** inspecionar quebras de linha (`CRLF` vs `LF`), espaços em branco acidentais e permissões de leitura das listas sintéticas.

---

## 5. Comandos Documentados (Diagnóstico Local)

```bash
# 1. Verificar formato de quebra de linha de listas locais (detectar CRLF do Windows)
file wordlists/lista_sintetica_lab.txt

# 2. Verificar se há espaços extras ou caracteres ocultos no fim das linhas
cat -A wordlists/lista_sintetica_lab.txt | head -n 10

# 3. Inspecionar apenas linhas de erro ou alerta em um log local do Medusa
grep -E "ERROR|WARNING|SUCCESS" logs/examples/medusa_http_dvwa_sample.log

# 4. Rodar detecção automatizada de anomalias e falsos positivos via analisador offline
python3 scripts/log_analyzer.py --input logs/examples --output reports/sample_summary.md --format markdown
```

---

## 6. Explicação dos Parâmetros

- **`file <arquivo>`:** identifica se o arquivo texto possui terminadores `CRLF` (*with CRLF line terminators*), causa frequente de falsos negativos.
- **`cat -A`:** torna visíveis caracteres de controle (`^M` para `\r`, `$` marcando o fim da linha e espaços excedentes).
- **`grep -E`:** filtra rapidamente eventos críticos (`ERROR`, `WARNING`, `SUCCESS`) para triagem inicial antes da análise completa com `log_analyzer.py`.

---

## 7. Resultado Observado (Catálogo de Falsos Positivos e Erros Comuns)

### 7.1 Falsos Positivos Clássicos

| Cenário | Sintoma no Log | Causa Raiz Técnica | Como Validar e Corrigir |
| :--- | :--- | :--- | :--- |
| **HTTP `200 OK` no DVWA** | Múltiplas ou todas as tentativas aparecem como `[SUCCESS]` | Página de login retorna `HTTP 200 OK` mesmo na falha; `DENY-SIGNAL` ausente ou com texto diferente do HTML real | Inspecionar o HTML real da falha e confirmar manualmente no navegador |
| **Redirecionamento HTTP `302` não acompanhado** | Resultados inconsistentes entre tentativas | Servidor redireciona tanto sucesso quanto falha (`302 Found` para páginas diferentes), confundindo heurísticas simples | Comparar cabeçalho `Location` via `curl -I` e validar sessão legítima |
| **Mapeamento `Guest` no SMB (Samba)** | Contas inexistentes ou entradas incorretas retornam `[SUCCESS]` | Diretiva `map to guest = bad user` no `smb.conf` converte falhas em sessão anônima `nobody`/`guest` | Testar com `smbclient -L //IP -U usuario_inexistente` e verificar se o retorno é sessão *guest* |
| **FTP com login anônimo ou banner atípico** | Retorno positivo para credenciais genéricas | Servidor aceita `anonymous`/`ftp` ou envia código `230` em fluxo customizado | Validar via cliente `ftp` nativo e conferir diretório (`pwd`) e permissões |

### 7.2 Falsos Negativos e Erros de Configuração

| Cenário | Sintoma no Log | Causa Raiz Técnica | Solução no Laboratório |
| :--- | :--- | :--- | :--- |
| **Excesso de *threads* (`-t` elevado)** | `[ERROR] Connection reset by peer` ou `Failed to connect` | Daemon alvo (`vsftpd`, Apache, Samba) atinge `max_per_ip`/`max_clients` e derruba conexões | Reduzir paralelismo para `-t 1` a `-t 4` e observar estabilidade |
| **Quebra de linha `CRLF` (`\r\n`)** | 100% de falhas mesmo com conta de teste conhecida | Lista editada no Windows acrescenta `\r` ao final de cada linha | Converter para LF (`dos2unix` ou `sed -i 's/\r$//'`) |
| **Token anti-CSRF no DVWA (*High*/*Impossible*)** | Todas as requisições falham ou redirecionam | `user_token` muda a cada carregamento da página e não é atualizado pelo Medusa | Reconhecer limitação da ferramenta; documentar eficácia do controle defensivo |
| **Sessão expirada (`PHPSESSID` inválido)** | Redirecionamento contínuo para `login.php` | Cookie de sessão expirou ou foi reiniciado pelo servidor Apache/PHP | Revalidar estado da aplicação no navegador local (sem gravar cookies em relatórios) |
| **Troca de IP por DHCP no VirtualBox** | `Host unreachable` ou `Connection timed out` | Após reiniciar VMs, o DHCP do `vboxnet0` alterou o endereço histórico | Confirmar IP atual com `ip -br addr show` em cada VM antes de testar |
| **Módulo incorreto (`-M http` em formulário HTML)** | Erros de protocolo ou nenhum resultado coerente | `-M http` espera desafio `401 Unauthorized` (Basic/Digest), não formulário HTML | Consultar `medusa -M <mod> -q` e diferenciar autenticação de protocolo vs. formulário |

---

## 8. Evidências

O arquivo [logs/examples/medusa_http_dvwa_sample.log](../logs/examples/medusa_http_dvwa_sample.log) e o arquivo [logs/examples/medusa_smb_spray_sample.log](../logs/examples/medusa_smb_spray_sample.log) incluem casos sintéticos específicos de alertas de falso positivo (múltiplos `[SUCCESS]` para o mesmo usuário e aviso de mapeamento *guest*) que são sinalizados automaticamente pelo `scripts/log_analyzer.py`.

---

## 9. Análise Técnica

Um padrão fundamental em análise de logs de autenticação é o **princípio da anomalia de alta taxa de sucesso**: em qualquer auditoria realista, se mais de uma senha distinta é reportada como válida para o mesmo par `(host, módulo, usuário)`, há praticamente certeza de **falso positivo** (seja por string de erro incorreta em HTTP ou por degradação para *guest* em SMB). O script `scripts/log_analyzer.py` incorpora exatamente essa heurística defensiva para alertar o analista automaticamente.

---

## 10. Limitações

- Heurísticas automáticas detectam padrões evidentes (ex.: múltiplos sucessos para o mesmo usuário ou palavras-chave como `guest`/`anonymous`), mas **não eliminam a necessidade de validação independente** em caso de um único sucesso isolado.
- Erros silenciosos de firewall (*DROP* em vez de *REJECT*) manifestam-se apenas como lentidão ou timeout, exigindo verificação de conectividade na camada de rede.

---

## 11. Recomendações Defensivas

- **Para equipes de defesa (Blue Team):**
  - Evitar `map to guest = bad user` em servidores Samba produtivos — além de confundir auditores, expõe compartilhamentos involuntariamente a qualquer usuário não autenticado;
  - Padronizar mensagens genéricas de erro de autenticação ("Usuário ou senha inválidos") para impedir enumeração de contas válidas por diferença de resposta (*user enumeration*);
  - Manter controles anti-CSRF e bloqueio progressivo, que comprovadamente geram falhas consistentes em ferramentas automatizadas tradicionais.
