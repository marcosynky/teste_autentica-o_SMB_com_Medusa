# Guia dos Diagramas do Projeto

Os diagramas deste repositório são mantidos em formato **Mermaid** dentro de [arquitetura-laboratorio.md](./arquitetura-laboratorio.md) por oferecerem versionamento limpo em Git e renderização nativa no GitHub.

## Como Visualizar

- **GitHub:** abra diretamente o arquivo `diagrams/arquitetura-laboratorio.md` no navegador.
- **VS Code / IDEs compatíveis:** utilize o *Markdown Preview* com suporte nativo ou extensão *Markdown Preview Mermaid Support*.
- **Mermaid Live Editor:** copie qualquer bloco ` ```mermaid ` para o editor online caso deseje exportar versões em PNG ou SVG para apresentações ou artigos.

## Diagramas Disponíveis

1. **Topologia de Rede Virtual (Oracle VirtualBox — Host-Only):** posicionamento do Kali Linux, Metasploitable 2 e Ubuntu/DVWA no segmento isolado `192.168.56.0/24`.
2. **Fluxo Metodológico da Auditoria de Autenticação:** etapas padronizadas desde a confirmação de escopo até as recomendações defensivas.
3. **Sequência de Validação Independente vs. Falso Positivo:** demonstração da verificação obrigatória antes de classificar uma credencial como válida.
4. **Pipeline Offline do `scripts/log_analyzer.py`:** fluxo de leitura, parsing, sanitização automática e geração de relatórios.
5. **Arquitetura de Defesa em Profundidade:** camadas de mitigação contra ataques de força bruta e password spraying.
