export interface ShowcaseStat {
  /** Short label, e.g. "Custom backend code" */
  label: string
  /** The headline value, e.g. "~300 lines" */
  value: string
}

export interface ShowcaseFrontmatter {
  /** Company / product name, e.g. "RifePlayer" */
  company: string
  /** Short title shown on cards and in <title>, e.g. "RifePlayer: a Rife frequency therapy platform" */
  title: string
  /** One-sentence summary used on the listing card */
  summary: string
  /** Public site URL for the showcased product */
  url: string
  /** Industry / category tag, e.g. "Health & Wellness" */
  industry: string
  /** Logo shown in page metadata / OG image fallback */
  logo?: string
  /** App screenshot shown on the listing card and detail header */
  image?: {
    url: string
    alt: string
  }
  /** Headline stat callouts shown at the top of the detail page and on the card */
  stats: ShowcaseStat[]
  /** Freeform tags, e.g. ['Cloudflare Workers', 'D1', 'Plugins'] */
  tags: string[]
  publishedAt: string
  updatedAt?: string
  /** Shown first on /showcase */
  featured?: boolean
  draft?: boolean
}

export interface Showcase extends ShowcaseFrontmatter {
  slug: string
  content: string
}

export interface ShowcaseMeta extends Omit<Showcase, 'content'> {}
