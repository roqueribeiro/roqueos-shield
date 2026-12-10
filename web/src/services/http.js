/**
 * Cliente HTTP da tela standalone.
 *
 * A sessão é o cookie `rs_session` (httpOnly): o JavaScript não vê credencial
 * nenhuma. Toda escrita leva o cabeçalho `X-RoqueShield`, que o shield exige em
 * escrita por cookie (é o que impede CSRF: outro site não consegue pôr cabeçalho
 * próprio sem preflight, e o shield não libera CORS).
 */
const ESCRITA = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
const ouvintesDe401 = new Set()

export function aoPerderSessao(fn) {
  ouvintesDe401.add(fn)
  return () => ouvintesDe401.delete(fn)
}

export class ErroHttp extends Error {
  constructor(status, detalhe) {
    super(typeof detalhe === 'string' ? detalhe : `HTTP ${status}`)
    this.status = status
    this.detail = detalhe
  }
}

// Servidor que aceita a conexão e não responde deixava a tela girando para sempre.
// 30 s cobre listar modelos de um provedor lento; relatório grande vai por outro caminho.
const PRAZO_MS = 30000

export async function http(metodo, caminho, corpo) {
  const headers = { Accept: 'application/json' }
  if (ESCRITA.has(metodo)) headers['X-RoqueShield'] = '1'
  if (corpo !== undefined) headers['Content-Type'] = 'application/json'
  let r
  try {
    r = await fetch(caminho, {
      method: metodo,
      headers,
      credentials: 'same-origin',
      body: corpo === undefined ? undefined : JSON.stringify(corpo),
      signal: AbortSignal.timeout(PRAZO_MS),
    })
  } catch (e) {
    // Sem resposta (rede, prazo): status 0, para quem chama tratar como "sem servidor".
    throw new ErroHttp(0, e?.name === 'TimeoutError' ? 'prazo esgotado' : 'sem resposta')
  }
  if (r.status === 204) return null
  const tipo = r.headers.get('content-type') || ''
  const dado = tipo.includes('json') ? await r.json().catch(() => null) : await r.text()
  if (!r.ok) {
    if (r.status === 401) ouvintesDe401.forEach((fn) => fn())
    throw new ErroHttp(r.status, dado?.detail ?? dado)
  }
  return dado
}

export const get = (c) => http('GET', c)
export const post = (c, b = {}) => http('POST', c, b)
export const put = (c, b = {}) => http('PUT', c, b)
export const patch = (c, b = {}) => http('PATCH', c, b)
export const del = (c) => http('DELETE', c)

/**
 * Envia um corpo binário cru (o `.tar.gz` do SAST) com progresso. `fetch` não dá
 * progresso de upload; o XHR dá. Mesma sessão e mesmo cabeçalho anti-CSRF do `http`.
 */
export function enviarBinario(caminho, blob, onProgress) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest()
    xhr.open('POST', caminho)
    xhr.withCredentials = true
    xhr.setRequestHeader('Accept', 'application/json')
    xhr.setRequestHeader('X-RoqueShield', '1')
    xhr.setRequestHeader('Content-Type', blob.type || 'application/gzip')
    if (onProgress) {
      xhr.upload.onprogress = (e) => {
        if (e.lengthComputable) onProgress(Math.round((e.loaded / e.total) * 100))
      }
    }
    xhr.onload = () => {
      let dado = null
      try {
        dado = JSON.parse(xhr.responseText)
      } catch {
        dado = xhr.responseText
      }
      if (xhr.status >= 200 && xhr.status < 300) return resolve(dado)
      if (xhr.status === 401) ouvintesDe401.forEach((fn) => fn())
      reject(new ErroHttp(xhr.status, dado?.detail ?? dado))
    }
    xhr.onerror = () => reject(new ErroHttp(0, 'sem resposta'))
    xhr.send(blob)
  })
}
