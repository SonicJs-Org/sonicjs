import { Metadata } from 'next'
import { notFound } from 'next/navigation'
import Image from 'next/image'
import { compileMDX } from 'next-mdx-remote/rsc'
import remarkGfm from 'remark-gfm'
import { getShowcase, getAllShowcases } from '@/lib/showcases'
import { Button } from '@/components/Button'
import { Callout } from '@/components/Callout'
import { formatDate } from '@/lib/utils'

// Force static generation - required for Cloudflare Workers deployment
export const dynamic = 'force-static'

interface PageProps {
  params: Promise<{ slug: string }>
}

export async function generateStaticParams() {
  const showcases = await getAllShowcases()
  return showcases.map((showcase) => ({ slug: showcase.slug }))
}

export async function generateMetadata({ params }: PageProps): Promise<Metadata> {
  const { slug } = await params
  const showcase = await getShowcase(slug)

  if (!showcase) {
    return {
      title: 'Showcase Not Found | SonicJS',
    }
  }

  return {
    title: `${showcase.title} | SonicJS Showcase`,
    description: showcase.summary,
    openGraph: {
      type: 'article',
      title: showcase.title,
      description: showcase.summary,
      url: `https://sonicjs.com/showcase/${showcase.slug}`,
      siteName: 'SonicJS',
      publishedTime: showcase.publishedAt,
      modifiedTime: showcase.updatedAt || showcase.publishedAt,
      images: [
        {
          url: showcase.image?.url || showcase.logo || 'https://sonicjs.com/sonicjs-og.png',
          width: 1792,
          height: 1024,
          alt: showcase.title,
        },
      ],
    },
    twitter: {
      card: 'summary_large_image',
      title: showcase.title,
      description: showcase.summary,
      images: [showcase.image?.url || showcase.logo || 'https://sonicjs.com/sonicjs-og.png'],
    },
    alternates: {
      canonical: `https://sonicjs.com/showcase/${showcase.slug}`,
    },
  }
}

export default async function ShowcasePage({ params }: PageProps) {
  const { slug } = await params
  const showcase = await getShowcase(slug)

  if (!showcase) {
    notFound()
  }

  const { content } = await compileMDX({
    source: showcase.content,
    components: {
      Button,
      Callout,
    },
    options: {
      mdxOptions: {
        remarkPlugins: [remarkGfm],
      },
    },
  })

  return (
    <article className="mx-auto max-w-4xl px-4 py-16 sm:px-6 lg:px-8">
      {/* Header */}
      <header className="mb-10">
        {showcase.logo && (
          <span className="mb-4 inline-flex items-center rounded-lg bg-white px-3 py-2 ring-1 ring-inset ring-zinc-900/5">
            <Image
              src={showcase.logo}
              alt={`${showcase.company} logo`}
              width={160}
              height={36}
              className="h-7 w-auto"
            />
          </span>
        )}

        <div className="flex items-center gap-2 text-sm text-zinc-500 dark:text-zinc-400">
          <a
            href="/showcase"
            className="font-medium text-emerald-600 hover:text-emerald-700 dark:text-emerald-400 dark:hover:text-emerald-300"
          >
            Showcase
          </a>
          <span aria-hidden="true">&middot;</span>
          <span>{showcase.industry}</span>
          <span aria-hidden="true">&middot;</span>
          <time dateTime={showcase.publishedAt}>{formatDate(showcase.publishedAt)}</time>
        </div>

        <h1 className="mt-3 text-3xl font-bold tracking-tight text-zinc-900 dark:text-white sm:text-4xl">
          {showcase.title}
        </h1>

        <p className="mt-4 text-lg text-zinc-600 dark:text-zinc-400">{showcase.summary}</p>

        <div className="mt-6">
          <Button href={showcase.url} target="_blank" rel="noopener noreferrer" variant="outline">
            <>Visit {showcase.company} →</>
          </Button>
        </div>
      </header>

      {/* App screenshot */}
      {showcase.image && (
        <div className="relative mb-12 aspect-video overflow-hidden rounded-2xl border border-zinc-200 dark:border-zinc-800">
          <Image
            src={showcase.image.url}
            alt={showcase.image.alt}
            fill
            className="object-cover object-top"
            sizes="(max-width: 1024px) 100vw, 896px"
            priority
          />
        </div>
      )}

      {/* Stat strip */}
      {showcase.stats.length > 0 && (
        <div className="mb-12 grid grid-cols-2 gap-4 rounded-2xl border border-zinc-200 bg-zinc-50 p-6 sm:grid-cols-4 dark:border-zinc-800 dark:bg-zinc-900">
          {showcase.stats.map((stat) => (
            <div key={stat.label} className="text-center">
              <dd className="text-2xl font-bold text-emerald-600 dark:text-emerald-400">
                {stat.value}
              </dd>
              <dt className="mt-1 text-xs text-zinc-500 dark:text-zinc-400">{stat.label}</dt>
            </div>
          ))}
        </div>
      )}

      {/* Content */}
      <div className="prose prose-zinc mx-auto dark:prose-invert prose-headings:scroll-mt-20 prose-headings:font-semibold prose-a:text-emerald-600 prose-a:no-underline hover:prose-a:text-emerald-700 prose-code:rounded prose-code:bg-zinc-100 prose-code:px-1.5 prose-code:py-0.5 prose-code:font-normal prose-code:before:content-none prose-code:after:content-none prose-pre:bg-zinc-900 dark:prose-a:text-emerald-400 dark:hover:prose-a:text-emerald-300 dark:prose-code:bg-zinc-800 lg:prose-lg">
        {content}
      </div>

      {/* Tags */}
      {showcase.tags.length > 0 && (
        <div className="mt-10 flex flex-wrap gap-2">
          {showcase.tags.map((tag) => (
            <span
              key={tag}
              className="rounded-full bg-zinc-100 px-4 py-1.5 text-sm font-medium text-zinc-600 dark:bg-zinc-800 dark:text-zinc-400"
            >
              {tag}
            </span>
          ))}
        </div>
      )}
    </article>
  )
}
