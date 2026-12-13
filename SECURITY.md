# Política de Segurança e Uso Ético (`SECURITY.md`)

Este repositório tem finalidade **estritamente educacional e defensiva**, documentando práticas de auditoria de autenticação realizadas em um laboratório local isolado para o desafio da DIO *"Simulando um Ataque de Brute Force de Senhas com Medusa e Kali Linux"*.

## 1. Escopo Autorizado

Todas as técnicas, comandos e exemplos aqui descritos aplicam-se **exclusivamente** a ambientes locais controlados, virtualizados e de propriedade do estudante ou explicitamente autorizados por escrito.

- **Nunca** execute testes de autenticação, reconhecimento ou enumeração contra endereços IP externos, domínios públicos ou redes corporativas sem autorização formal documentada.
- **Confirme o escopo antes de cada sessão:** endereços IP como `192.168.56.101`, `192.168.56.104` e `192.168.56.105` registrados nesta documentação são **registros históricos de laboratório** e devem ser verificados localmente antes de qualquer nova atividade.
- **Mantenha o isolamento de rede:** máquinas propositalmente vulneráveis (como Metasploitable 2 e Ubuntu com DVWA) devem permanecer exclusivamente em redes virtuais isoladas (ex.: *Host-Only* ou *Internal Network* no Oracle VirtualBox), sem exposição à internet ou à rede física (*Bridged*).

## 2. Regras de Sanitização e Privacidade

Antes de versionar qualquer arquivo, evidência ou relatório neste repositório:

1. **Não publique senhas reais** nem wordlists oriundas de vazamentos públicos.
2. **Não armazene tokens ou cookies de sessão** (ex.: `PHPSESSID`, `user_token`, cabeçalhos `Cookie`, `Set-Cookie`, `Authorization` ou JWTs). Substitua-os por `[REDACTED]`.
3. **Não declare credenciais como válidas sem evidência independente:** saídas automatizadas de ferramentas como o Medusa devem ser tratadas como *pendentes de validação* até verificação independente em cliente nativo (ex.: `ftp`, `smbclient`) dentro do laboratório.
4. **Mantenha logs brutos fora do controle de versão:** utilize o diretório `logs/raw/` (ignorado pelo `.gitignore`) para arquivos de trabalho locais e publique apenas relatórios sanitizados.

## 3. Garantias do Código Python (`scripts/log_analyzer.py`)

O utilitário Python incluído neste repositório foi projetado com segurança por padrão:

- Opera **100% offline**, apenas lendo arquivos de log locais já existentes;
- **Não** executa ataques, **não** invoca o Medusa nem comandos de sistema (`subprocess`), e **não** abre conexões de rede;
- Aplica mascaramento automático de padrões sensíveis (senhas, cookies, tokens e cabeçalhos de autorização) ao gerar relatórios em Markdown, JSON ou CSV.

## 4. Responsabilidade Legal

O uso indevido de ferramentas de auditoria de segurança contra sistemas de terceiros sem consentimento constitui infração legal (no Brasil, incluindo dispositivos da Lei nº 12.737/2012 e do Código Penal). O autor e mantenedores deste material não se responsabilizam por usos fora de ambientes educacionais isolados e autorizados.
