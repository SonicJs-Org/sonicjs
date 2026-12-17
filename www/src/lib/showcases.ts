import fs from 'fs'
import path from 'path'
import matter from 'gray-matter'
import { Showcase, ShowcaseMeta, ShowcaseFrontmatter } from '@/types/showcase'

const SHOWCASE_CONTENT_PATH = path.join(process.cwd(), 'content/showcases')

function getAllMdxFiles(dir: string): string[] {
  if (!fs.existsSync(dir)) {
    return []
  }

  return fs
    .readdirSync(dir, { withFileTypes: true })
    .filter((entry) => entry.isFile() && entry.name.endsWith('.mdx'))
    .map((entry) => path.join(dir, entry.name))
}

function toMeta(filePath: string): ShowcaseMeta | null {
  const fileContent = fs.readFileSync(filePath, 'utf-8')
  const { data, content: _content } = matter(fileContent)
  const fm = data as ShowcaseFrontmatter

  if (fm.draft && process.env.NODE_ENV === 'production') {
    return null
  }

  const slug = path.basename(filePath, '.mdx')

  return {
    slug,
    company: fm.company,
    title: fm.title,
    summary: fm.summary,
    url: fm.url,
    industry: fm.industry,
    logo: fm.logo,
    image: fm.image,
    stats: fm.stats || [],
    tags: fm.tags || [],
    publishedAt: fm.publishedAt,
    updatedAt: fm.updatedAt,
    featured: fm.featured || false,
    draft: fm.draft || false,
  }
}

export async function getAllShowcases(): Promise<ShowcaseMeta[]> {
  const files = getAllMdxFiles(SHOWCASE_CONTENT_PATH)

  return files
    .map(toMeta)
    .filter((item): item is ShowcaseMeta => item !== null)
    .sort((a, b) => {
      if (a.featured !== b.featured) return a.featured ? -1 : 1
      return new Date(b.publishedAt).getTime() - new Date(a.publishedAt).getTime()
    })
}

export async function getShowcase(slug: string): Promise<Showcase | null> {
  const files = getAllMdxFiles(SHOWCASE_CONTENT_PATH)
  const filePath = files.find((f) => path.basename(f, '.mdx') === slug)

  if (!filePath) {
    return null
  }

  const fileContent = fs.readFileSync(filePath, 'utf-8')
  const { data, content } = matter(fileContent)
  const fm = data as ShowcaseFrontmatter

  if (fm.draft && process.env.NODE_ENV === 'production') {
    return null
  }

  return {
    slug,
    company: fm.company,
    title: fm.title,
    summary: fm.summary,
    url: fm.url,
    industry: fm.industry,
    logo: fm.logo,
    image: fm.image,
    stats: fm.stats || [],
    tags: fm.tags || [],
    publishedAt: fm.publishedAt,
    updatedAt: fm.updatedAt,
    featured: fm.featured || false,
    draft: fm.draft || false,
    content,
  }
}
