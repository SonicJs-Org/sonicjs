import Link from 'next/link'
import Image from 'next/image'
import { ShowcaseMeta } from '@/types/showcase'

interface ShowcaseCardProps {
  showcase: ShowcaseMeta
  featured?: boolean
}

export function ShowcaseCard({ showcase, featured = false }: ShowcaseCardProps) {
  return (
    <article
      className={`group relative flex flex-col rounded-2xl border border-zinc-200 bg-white p-6 transition-all hover:border-zinc-300 hover:shadow-lg dark:border-zinc-800 dark:bg-zinc-900 dark:hover:border-zinc-700 ${
        featured ? 'md:col-span-2' : ''
      }`}
    >
      {showcase.image && (
        <div className="relative mb-4 aspect-video overflow-hidden rounded-xl border border-zinc-100 dark:border-zinc-800">
          <Image
            src={showcase.image.url}
            alt={showcase.image.alt}
            fill
            className="object-cover object-top transition-transform duration-300 group-hover:scale-105"
            sizes={featured ? '(max-width: 768px) 100vw, 66vw' : '(max-width: 768px) 100vw, 33vw'}
          />
        </div>
      )}

      <div className="flex items-center gap-2 text-sm text-zinc-500 dark:text-zinc-400">
        {showcase.logo && (
          <span className="inline-flex items-center rounded-md bg-white px-2 py-1 ring-1 ring-inset ring-zinc-900/5">
            <Image
              src={showcase.logo}
              alt={`${showcase.company} logo`}
              width={96}
              height={21}
              className="h-4 w-auto"
            />
          </span>
        )}
        <span className="font-medium text-emerald-600 dark:text-emerald-400">
          {showcase.industry}
        </span>
      </div>

      <h3
        className={`mt-3 font-semibold text-zinc-900 dark:text-white ${
          featured ? 'text-xl md:text-2xl' : 'text-lg'
        }`}
      >
        <Link href={`/showcase/${showcase.slug}`}>
          <span className="absolute inset-0" />
          {showcase.company}
        </Link>
      </h3>

      <p className={`mt-2 text-zinc-600 dark:text-zinc-400 ${featured ? '' : 'line-clamp-3'}`}>
        {showcase.summary}
      </p>

      {showcase.stats.length > 0 && (
        <dl className={`mt-4 grid gap-3 ${featured ? 'grid-cols-2 sm:grid-cols-4' : 'grid-cols-2'}`}>
          {showcase.stats.slice(0, featured ? 4 : 2).map((stat) => (
            <div key={stat.label}>
              <dd className="text-lg font-bold text-zinc-900 dark:text-white">{stat.value}</dd>
              <dt className="text-xs text-zinc-500 dark:text-zinc-400">{stat.label}</dt>
            </div>
          ))}
        </dl>
      )}

      <div className="mt-4 flex flex-wrap gap-2">
        {showcase.tags.slice(0, 4).map((tag) => (
          <span
            key={tag}
            className="rounded-full bg-zinc-100 px-3 py-1 text-xs font-medium text-zinc-600 dark:bg-zinc-800 dark:text-zinc-400"
          >
            {tag}
          </span>
        ))}
      </div>
    </article>
  )
}
