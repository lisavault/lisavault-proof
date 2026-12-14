/**
 * Records every network request a page (and any worker it starts) makes, through the
 * Chrome DevTools Protocol: URL, method, request headers as actually sent, request body,
 * status, response headers, and — for text responses — the response body.
 *
 * This sits OUTSIDE the app. The app cannot see it, switch it off, or choose what it
 * reports, which is the whole point.
 */
const SKIP_BODY = new Set(['Image', 'Font', 'Media', 'Stylesheet'])

export class Recorder {
  constructor() {
    this.entries = new Map()
    this.pending = []
  }

  get requests() {
    return [...this.entries.values()]
  }

  async attach(page) {
    await this.#watch(await page.createCDPSession(), 'page')
    page.on('workercreated', (worker) => this.#watch(worker.client, 'worker').catch(() => {}))
  }

  async #watch(session, origin) {
    const key = (id) => `${origin}:${id}`
    const entry = (id) => {
      const k = key(id)
      if (!this.entries.has(k)) this.entries.set(k, { id: k, source: origin, headers: {}, extraHeaders: {} })
      return this.entries.get(k)
    }

    session.on('Network.requestWillBeSent', (e) => {
      const r = entry(e.requestId)
      // A redirect re-uses the id: keep the hop we already saw as its own entry.
      if (r.url && e.redirectResponse) {
        this.entries.set(`${r.id}#${r.url}`, { ...r, status: e.redirectResponse.status })
      }
      Object.assign(r, {
        url: e.request.url,
        method: e.request.method,
        headers: e.request.headers,
        postData: e.request.postData ?? r.postData,
        resourceType: e.type,
        time: e.wallTime,
      })
      if (e.request.hasPostData && !e.request.postData) {
        this.pending.push(
          session
            .send('Network.getRequestPostData', { requestId: e.requestId })
            .then((d) => { r.postData = d.postData })
            .catch(() => { r.postDataUnavailable = true }),
        )
      }
    })
    // The headers Chrome really put on the wire, cookies included.
    session.on('Network.requestWillBeSentExtraInfo', (e) => {
      entry(e.requestId).extraHeaders = e.headers
    })
    session.on('Network.responseReceived', (e) => {
      Object.assign(entry(e.requestId), {
        status: e.response.status,
        responseHeaders: e.response.headers,
        mimeType: e.response.mimeType,
      })
    })
    session.on('Network.loadingFinished', (e) => {
      const r = entry(e.requestId)
      if (SKIP_BODY.has(r.resourceType) || r.method === 'OPTIONS') return
      this.pending.push(
        session
          .send('Network.getResponseBody', { requestId: e.requestId })
          .then((b) => {
            r.responseBody = b.base64Encoded ? Buffer.from(b.body, 'base64') : b.body
          })
          .catch(() => {}),
      )
    })
    session.on('Network.loadingFailed', (e) => {
      entry(e.requestId).failed = e.errorText
    })

    await session.send('Network.enable', { maxPostDataSize: 10 * 1024 * 1024 })
  }

  /** Wait for every body we asked Chrome for. */
  async settle() {
    while (this.pending.length) await Promise.allSettled(this.pending.splice(0))
  }
}

/** Everything a request carried outward, as one string to search. */
export function outbound(r) {
  return [r.url, JSON.stringify(r.headers ?? {}), JSON.stringify(r.extraHeaders ?? {}), r.postData ?? ''].join('\n')
}

export function responseText(r) {
  if (r.responseBody == null) return ''
  return Buffer.isBuffer(r.responseBody) ? r.responseBody.toString('latin1') : r.responseBody
}
