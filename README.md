<p align="center">
  <a href="https://ag.tavardt.com/pt/">
    <img src="https://ag.tavardt.com/assets/img/tavardt-banner.png" alt="TAVARDT" width="1024" />
  </a>
</p>

# Auditor de Cabeçalhos HTTP & CNCS & RGPD Art. 32

[![CI](https://github.com/TAVARDT-Portugal/analise-cabecalhos-seguranca-cncs/actions/workflows/ci.yml/badge.svg)](https://github.com/TAVARDT-Portugal/analise-cabecalhos-seguranca-cncs/actions/workflows/ci.yml)
[![TAVARDT Diagnóstico Web](https://img.shields.io/badge/TAVARDT-Diagn%C3%B3stico%20Web-1e00ff.svg)](https://tools.tavardt.com/pt/analise-cabecalhos-seguranca/)
[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

Quadro Nacional de Referência para a Cibersegurança (CNCS), RGPD Art. 32.º e Lei n.º 58/2019 em Portugal

***

## 1. Âmbito Técnico e Normativo

* **Strict-Transport-Security (HSTS)** (`max-age >= 15552000s`)
* **Content-Security-Policy (CSP)**
* **Proteção Anti-Clickjacking (X-Frame-Options / frame-ancestors)**
* **X-Content-Type-Options (nosniff)**
* **Referrer-Policy**
* **Permissions-Policy**
* **Ocultação de Versão de Servidor (Server / X-Powered-By)**

***

## 2. Utilização Rápida (CLI Sem Dependências)

```bash
python scanner.py https://o-seu-site.pt
python scanner.py https://o-seu-site.pt --markdown --strict
```

```text
==============================================================
  TAVARDT: Auditor HTTP de Segurança & CNCS & RGPD Art. 32
==============================================================
  Alvo: https://o-seu-site.pt
  Pontuação:  [####################] 100/100 (Nota A+)
  Estado: CONFORME (>= 80)
==============================================================
```

***

## 3. Automação no GitHub Actions (CI/CD)

```yaml
name: HTTP Security Audit
on: [push, pull_request]

jobs:
  http-security:
    runs-on: ubuntu-latest
    steps:
      - uses: TAVARDT-Portugal/analise-cabecalhos-seguranca-cncs@v1
        with:
          target: https://o-seu-site.pt
          strict: "true"
          format: "markdown"
```

***

## 4. Testes Automatizados

```bash
python -m unittest discover -s tests -p "test_*.py" -v
```

***

## 5. Perguntas Frequentes (FAQ Legal & Técnico)

### 1. Como os cabeçalhos HTTP apoiam o Art. 32.º do RGPD e o CNCS?

O Art. 32.º exige medidas técnicas para assegurar confidencialidade e integridade. HSTS, CSP e `nosniff` protegem o transporte e previnem injeção de scripts.

### 2. Porque é penalizada a exposição de versões em `Server` ou `X-Powered-By`?

Divulgar versões exatas de software facilita o mapeamento automático de vulnerabilidades conhecidas por atacantes.

### 3. `CSP frame-ancestors` substitui o `X-Frame-Options`?

Sim. O auditor aceita qualquer uma das duas diretivas para validar a proteção contra clickjacking.

### 4. Qual o `max-age` mínimo recomendado para HSTS em Portugal?

Pelo menos `15552000` segundos (6 meses), recomendando-se `31536000` (1 ano).

### 5. Como bloquear deploys não conformes no GitHub Actions?

Configure a GitHub Action com `strict: "true"` para falhar automaticamente qualquer build abaixo de 80/100.

***

## Ligações Úteis

* **Analisador Web Gratuito:** https://tools.tavardt.com/pt/analise-cabecalhos-seguranca/
* **Portal Corporativo:** https://o-seu-site.pt
* **Contacto Técnico:** https://ag.tavardt.com/pt/contacto/

***

## Licença

Distribuído sob a Licença MIT. Consulte [LICENSE](LICENSE).

© 2027 TAVARDT. Todos os direitos reservados.
