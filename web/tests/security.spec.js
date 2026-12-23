import { describe, expect, it } from 'vitest'
import { JSDOM } from 'jsdom'
import { toHtml } from '../src/utils/pentest/reportExporters.js'
import { inferirTipo } from '../src/components/roqueos/apps/pentest/utils/alvo.js'
import {
  decisao,
  lerGitignore,
  selecionarArquivos,
} from '../src/components/roqueos/apps/pentest/utils/empacotarPasta.js'

describe('leitura de texto no formulário', () => {
  it.each([
    ['*.example.org.', 'domain'],
    ['dev.example.org', 'domain'],
    ['nginx:1.27', 'image'],
    ['registry.local:5000/org/app:v2', 'image'],
    ['org/repo@sha256:' + 'a'.repeat(64), 'image'],
    ['[::1]/128', 'host'],
    ['127.0.0.1:8080', 'host'],
    ['dev:80', 'host'],
    ['example..org', null],
    ['a'.repeat(64) + '.org', null],
  ])('%s', (value, expected) => expect(inferirTipo(value)).toBe(expected))

  it('rejeita entradas longas com sufixo inválido', () => {
    for (const text of ['a.', 'a/', ':']) expect(inferirTipo(text.repeat(30000) + '!')).toBeNull()
  })
})

describe('seleção local de arquivos', () => {
  it('respeita raiz, diretórios, classes e negações', () => {
    const rules = lerGitignore('/config\n*.log\n!public.log\n**/secret[0-9].?\n/cache/\na/**/b\n[!a]bc')
    expect(decisao(rules, 'config', false)).toBe(true)
    expect(decisao(rules, 'nested/config', false)).toBeUndefined()
    expect(decisao(rules, 'nested/public.log', false)).toBe(false)
    expect(decisao(rules, 'cache', false)).toBeUndefined()
    expect(decisao(rules, 'cache', true)).toBe(true)
    for (const name of ['private.log', 'secret0.a', 'a/b/secret9.b', 'a/b', 'a/t/u/b', 'bbc']) {
      expect(decisao(rules, name, false)).toBe(true)
    }
    for (const name of ['abc', 'secretx.a', 'a/xxb', 'x/a/b']) {
      expect(decisao(rules, name, false)).toBeUndefined()
    }
  })

  it('trata metacaracteres como texto e não retrocede em sequências de curingas', () => {
    const rules = lerGitignore('a+(test).txt\n' + '*a'.repeat(200) + 'b')
    expect(decisao(rules, 'a+(test).txt', false)).toBe(true)
    expect(decisao(rules, 'a'.repeat(1000), false)).toBeUndefined()
  })

  it('não prossegue com regras ilegíveis ou grandes demais', async () => {
    expect(() => lerGitignore('[z-a]')).toThrow(RangeError)
    expect(() => lerGitignore('*'.repeat(4097))).toThrow(RangeError)
    await expect(selecionarArquivos([{ caminho: 'repo/.gitignore', size: 1048577 }]))
      .rejects.toThrow(RangeError)
  })

  it('mantém as exclusões e a precedência das regras por pasta', async () => {
    const file = (nome, texto = '') => ({ caminho: 'repo/' + nome, size: 50, text: async () => texto })
    const { arquivos } = await selecionarArquivos([
      file('.gitignore', '*.local\nprivate/'), file('src/.gitignore', '!public.local'),
      file('private/foo'), file('src/app.local'), file('src/public.local'),
    ])
    expect(arquivos.map((f) => f.caminho)).toEqual(['.gitignore', 'src/.gitignore', 'src/public.local'])
  })
})

it('mantém dados do relatório como texto e limita classes CSS', () => {
  const marker = '" class="printbtn"><em data-check="t">texto</em>&'
  const { DOMParser } = new JSDOM().window
  const doc = new DOMParser().parseFromString(toHtml({
    target: { primary_value: marker, asset_type: marker },
    scan: { id: marker, started_at: marker, finished_at: marker },
    compliance: { risk_grade: marker, lgpd: { [marker]: marker }, risk_index: marker },
    summary: { counts_by_severity: { high: marker } },
    vulnerabilities: [{
      title: marker, severity: marker, category: marker, confidence: marker,
      discovered_by: { tool: marker, rule_id: marker },
      classification: { cve: marker }, instances: [{ location: { url: marker } }],
      ai_triage: { rationale: marker, business_impact: marker, suggested_remediation: marker },
    }],
  }), 'text/html')
  expect(doc.querySelector('em, [data-check]')).toBeNull()
  expect(doc.querySelectorAll('.printbtn')).toHaveLength(1)
  expect(doc.querySelector('.finding h3').textContent).toContain(marker)
  expect(doc.querySelector('.finding .sev').className).toBe('sev sev--unknown')
  expect(doc.querySelector('.posture .g').className).toBe('g g--unknown')
  expect(doc.querySelectorAll('.finding p')).toHaveLength(3)
  for (const p of doc.querySelectorAll('.finding p')) expect(p.textContent).toBe(marker)
  expect(doc.querySelector('.kv tbody').textContent).not.toContain(marker)
  expect(doc.querySelector('.metatbl').textContent).toContain(marker)
  expect(doc.querySelector('title').textContent).toContain(marker)
})
