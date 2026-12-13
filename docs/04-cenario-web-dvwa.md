# 04 — Cenário Web com DVWA (Ubuntu Isolado)

> [!CAUTION]
> O **DVWA (Damn Vulnerable Web Application)** é uma aplicação web propositalmente vulnerável. Ela **deve permanecer estritamente isolada na rede Host-Only do Oracle VirtualBox**, nunca exposta em modo *Bridged*, *Port Forwarding* ou redes compartilhadas. O endereço `192.168.56.104` é um registro histórico e precisa ser confirmado antes de qualquer nova atividade.

---

## 1. Objetivo

Compreender como funciona a autenticação baseada em formulários HTTP e gerenciamento de sessões no **DVWA** hospedado na VM Ubuntu do laboratório, analisar por que formulários web apresentam maior incidência de falsos positivos e falsos negativos em auditorias automatizadas (como os módulos `http` e `web-form` do Medusa 2.3), e estudar o impacto progressivo de controles defensivos nos níveis de segurança do DVWA (*Low*, *Medium*, *High* e *Impossible*).

---

## 2. Ferramentas

- **Ubuntu + DVWA (Apache/PHP/MySQL):** aplicação web de laboratório isolada na rede *Host-Only*.
- **Navegador local (na VM Kali Linux):** inspeção do fluxo legítimo de autenticação e níveis de segurança do DVWA.
- **Nmap e `curl` (inspeção de cabeçalhos):** confirmação da porta HTTP (`80/tcp`) e códigos de status (`200`, `302`).
- **Medusa 2.3 (consulta aos módulos `http` e `web-form`):** análise conceitual das diferenças entre autenticação de protocolo HTTP e formulários HTML.
- **Logs do Apache (`/var/log/apache2/access.log`):** análise defensiva de requisições recebidas pelo servidor web.

---

## 3. Pré-requisitos

1. Confirmar que a VM Ubuntu com DVWA possui **apenas 1 adaptador de rede configurado como Host-Only (`vboxnet0`)**.
2. Confirmar localmente o IP ativo da VM Ubuntu (`ip -br addr show`).
3. Garantir que o serviço Apache/MySQL do DVWA esteja operacional apenas na interface interna do laboratório.
4. Estabelecer a regra estrita de sanitização: **nenhum valor de cookie (`PHPSESSID`, `security`) ou token anti-CSRF (`user_token`) deve ser copiado para relatórios ou commits Git** — sempre mascarar como `[REDACTED]`.

---

## 4. Procedimento

1. **Verificação de isolamento e conectividade:** confirmar que o serviço HTTP responde exclusivamente dentro da sub-rede `192.168.56.0/24`.
2. **Inspeção de cabeçalhos HTTP:** observar os códigos de resposta (`200 OK` vs `302 Found`), o cabeçalho `Location` em redirecionamentos e a presença de cookies de sessão emitidos pelo PHP.
3. **Análise dos níveis de segurança do DVWA:** comparar no próprio código/interface educacional do DVWA como a proteção do endpoint de autenticação evolui entre *Low* (sem atraso e sem proteção anti-CSRF), *Medium* (introdução de atraso `sleep` por falha), *High* (token anti-CSRF renovado por requisição) e *Impossible* (bloqueio temporário de conta + anti-CSRF + boas práticas de consulta).
4. **Diferenciação dos módulos no Medusa 2.3:** consultar `medusa -M http -q` e `medusa -M web-form -q` para entender por que o módulo `http` (voltado a Basic/Digest/NTLM) não se aplica a formulários HTML comuns, e quais critérios de sucesso/falha o módulo `web-form` exige (`DENY-SIGNAL` / string de erro) para evitar falsos positivos.
5. **Validação independente e higiene de evidências:** qualquer resultado observado no laboratório deve ser conferido manualmente no navegador/fluxo legítimo, garantindo que cookies e tokens sejam removidos antes de salvar evidências.
6. **Análise de logs do servidor Apache:** verificar no servidor Ubuntu como requisições repetitivas a páginas de login aparecem no `access.log`.

---

## 5. Comandos Documentados

> [!NOTE]
> Os comandos abaixo são de inspeção de serviço, verificação de cabeçalhos HTTP, consulta de documentação de módulos do Medusa 2.3 e observação defensiva de logs no servidor web.

```bash
# 1. Confirmar porta HTTP e banner do servidor web no Ubuntu isolado
nmap -sV -p 80 192.168.56.104

# 2. Inspecionar cabeçalhos HTTP sem exibir corpo ou persistir cookies em disco
curl -I http://192.168.56.104/dvwa/login.php

# 3. Consultar opções específicas dos módulos web no Medusa 2.3
medusa -M http -q
medusa -M web-form -q

# 4. (Na VM Ubuntu/DVWA — visão defensiva) Observar requisições recentes no log do Apache
sudo tail -n 30 /var/log/apache2/access.log
```

### Matriz de Conceitos e Parâmetros do Módulo `web-form` (Medusa 2.3)

| Elemento / Parâmetro | Função Técnica no Estudo Web | Risco de Erro se Mal Configurado |
| :--- | :--- | :--- |
| `-M web-form` | Seleciona o módulo dedicado a formulários HTML (em vez de `-M http`). | Usar `-M http` contra formulário PHP gera falhas ou comportamento inconsistente. |
| `-m FORM:<caminho>` | Define o endpoint relativo do formulário avaliado no servidor local. | Caminho incorreto resulta em `404 Not Found` ou redirecionamento constante. |
| `-m DENY-SIGNAL:<texto>` | Define a string que identifica resposta de autenticação rejeitada. | Se a string não corresponder exatamente à resposta HTML (ou redirecionamento), **todas as tentativas viram falsos positivos**. |
| `-t 1` ou `-t 2` | Limita concorrência para não esgotar *workers* do Apache/PHP no laboratório. | Valores altos causam timeouts (`503`/`504`) e perda de respostas válidas. |
| `-O logs/raw/medusa_dvwa.log` | Salva a saída localmente para posterior sanitização pelo `log_analyzer.py`. | Evita transcrição manual suscetível a vazar cookies/tokens. |

---

## 6. Explicação dos Parâmetros

- **`curl -I`:** realiza requisição `HEAD` exibindo apenas os cabeçalhos HTTP (`HTTP/1.1 200 OK`, `Set-Cookie`, `Location`), permitindo confirmar se a rota existe e se exige redirecionamento sem poluir o terminal.
- **`medusa -M http -q` vs. `medusa -M web-form -q`:** demonstra diretamente na versão 2.3 a diferença estrutural entre autenticação HTTP no cabeçalho `Authorization` e autenticação em formulários HTML com gestão de estado por cookie.
- **`DENY-SIGNAL`:** em autenticação web, o servidor frequentemente retorna `HTTP 200 OK` tanto para páginas de erro quanto para páginas autenticadas (ou `HTTP 302` redirecionando para `login.php` novamente). Sem um critério inequívoco de falha, ferramentas automatizadas classificam erroneamente respostas `200 OK` como sucesso.

---

## 7. Resultado Observado

No estudo controlado do DVWA em laboratório (ilustrado pelo log sanitizado em `logs/examples/medusa_http_dvwa_sample.log`):

- **Comportamento de redirecionamento e status HTTP:** respostas `302 Found` para páginas protegidas ou retorno `200 OK` com mensagem de erro exigem análise cuidadosa do corpo HTML e cabeçalho `Location`.
- **Impacto dos níveis do DVWA:**
  - *Low:* aceita requisições sequenciais sem atraso nem validação de token por requisição.
  - *Medium:* adiciona atraso artificial (*throttling* por `sleep`), reduzindo drasticamente a taxa de tentativas por segundo.
  - *High:* introduz token anti-CSRF (`user_token`) renovado a cada resposta, inviabilizando módulos estáticos como o `web-form` padrão do Medusa 2.3.
  - *Impossible:* combina token anti-CSRF, bloqueio temporário de conta após falhas consecutivas e consultas parametrizadas.
- **Sensibilidade a falsos positivos:** uma configuração incorreta de sinal de erro (`DENY-SIGNAL`) ou uma sessão expirada (`PHPSESSID` inválido) produz registros enganosos no log do Medusa, reforçando a necessidade de validação independente.

---

## 8. Evidências

Exemplo sanitizado de cabeçalhos e registros (com todos os cookies e tokens mascarados):

- Arquivo de log sintético sanitizado: [logs/examples/medusa_http_dvwa_sample.log](../logs/examples/medusa_http_dvwa_sample.log)

```text
HTTP/1.1 200 OK
Server: Apache/2.4.x (Ubuntu)
Set-Cookie: PHPSESSID=[REDACTED]; path=/; HttpOnly
Set-Cookie: security=low; path=/
Content-Type: text/html; charset=UTF-8
```

Exemplo sanitizado de entrada no log do servidor Apache (`/var/log/apache2/access.log`):

```text
192.168.56.105 - - [12/Dec/2026:14:05:11 -0300] "GET /dvwa/login.php HTTP/1.1" 200 1523 "-" "Mozilla/5.0"
```

> **Regra de conformidade:** cookies (`PHPSESSID`), cabeçalhos `Cookie`/`Set-Cookie`, tokens `user_token` e credenciais nunca são preservados em texto claro. O utilitário `scripts/log_analyzer.py` realiza essa sanitização automaticamente.

---

## 9. Análise Técnica

1. **Autenticação *stateless* vs. *stateful*:** o HTTP é originalmente *stateless*, utilizando cookies (`PHPSESSID`) para manter estado entre requisições. Ferramentas que não acompanham renovação de sessão ou redirecionamentos perdem o contexto rapidamente.
2. **Por que HTTP 200 induz a erro:** diferentemente de protocolos como FTP (`230` vs `530`), aplicações web frequentemente respondem `200 OK` mesmo quando o login falha, apenas renderizando uma mensagem de erro no HTML.
3. **Eficácia didática dos níveis do DVWA:** observar a transição de *Low* para *Impossible* demonstra de forma prática que controles simples de aplicação (atraso progressivo, bloqueio de conta e token anti-CSRF) elevam significativamente o custo de automação.

---

## 10. Limitações

- **Tokens anti-CSRF dinâmicos:** o Medusa 2.3 não extrai nem reenvia automaticamente tokens HTML dinâmicos como `user_token` no nível *High* ou *Impossible*.
- **Ausência de execução de JavaScript:** aplicações modernas (SPAs, fluxos OAuth2/OIDC, proteção anti-bot/CAPTCHA) não são suportadas por módulos simples de formulário.
- **Risco de vazamento acidental em logs verbosos:** níveis altos de verbosidade (`-v 5`/`-v 6`) podem gravar cabeçalhos `Cookie` ou parâmetros de requisição em disco; por isso logs brutos devem ficar restritos a `logs/raw/` e sempre passar por sanitização.

---

## 11. Recomendações Defensivas

1. **Isolamento absoluto de ambientes de teste:** manter aplicações vulneráveis de treinamento (DVWA, Juice Shop, WebGoat) apenas em redes virtuais isoladas (*Host-Only* ou *Internal Network*), desligando a VM ao finalizar os estudos.
2. **Proteções na camada de aplicação:**
   - Implementar **bloqueio temporário de conta** e **atraso exponencial** (*exponential backoff*) por combinação de usuário e IP;
   - Utilizar **tokens anti-CSRF** de uso único renovados por sessão/requisição;
   - Exigir **HTTPS (TLS 1.2/1.3)** em qualquer formulário de autenticação real, definindo flags `Secure`, `HttpOnly` e `SameSite=Lax/Strict` nos cookies de sessão;
   - Adotar **MFA (Autenticação Multifator)** para contas administrativas e usuários críticos.
3. **Proteção de borda e detecção:** aplicar *rate limiting* no servidor web/proxy reverso (Nginx `limit_req_zone`, Apache `mod_evasive` ou WAF) e monitorar picos de requisições `POST`/`GET` em rotas de login no SIEM.
