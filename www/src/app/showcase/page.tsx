import { Metadata } from 'next'
import { getAllShowcases } from '@/lib/showcases'
import { ShowcaseCard } from './components/ShowcaseCard'

// Force static generation - required for Cloudflare Workers deployment
export const dynamic = 'force-static'

export const metadata: Metadata = {
  title: 'Showcase | SonicJS',
  description:
    'Real products running on SonicJS — see what teams actually built, and the custom backend code they got to skip.',
  keywords: ['sonicjs showcase', 'sonicjs case studies', 'sonicjs customers', 'headless cms examples'],
  openGraph: {
    type: 'website',
    title: 'Showcase | SonicJS',
    description:
      'Real products running on SonicJS — see what teams actually built, and the custom backend code they got to skip.',
    url: 'https://sonicjs.com/showcase',
    siteName: 'SonicJS',
    images: [
      {
        url: 'https://sonicjs.com/sonicjs-og.png',
        width: 1792,
        height: 1024,
        alt: 'SonicJS Showcase',
      },
    ],
  },
  twitter: {
    card: 'summary_large_image',
    title: 'Showcase | SonicJS',
    description:
      'Real products running on SonicJS — see what teams actually built, and the custom backend code they got to skip.',
    images: ['https://sonicjs.com/sonicjs-og.png'],
  },
  alternates: {
    canonical: 'https://sonicjs.com/showcase',
  },
}

export default async function ShowcasePage() {
  const showcases = await getAllShowcases()
  const [featured, ...rest] = showcases

  return (
    <div className="mx-auto max-w-7xl px-4 py-16 sm:px-6 lg:px-8">
      {/* Hero */}
      <div className="mb-16 text-center">
        <h1 className="text-4xl font-bold tracking-tight text-zinc-900 dark:text-white sm:text-5xl">
          Showcase
        </h1>
        <p className="mx-auto mt-4 max-w-2xl text-lg text-zinc-600 dark:text-zinc-400">
          Real products running on SonicJS, and what they got out of it — in their own numbers.
        </p>
      </div>

      {showcases.length > 0 ? (
        <>
          {featured && (
            <section className="mb-16">
              <div className="max-w-5xl mx-auto">
                <ShowcaseCard showcase={featured} featured />
              </div>
            </section>
          )}

          {rest.length > 0 && (
            <section>
              <div className="grid gap-8 md:grid-cols-2 lg:grid-cols-3">
                {rest.map((showcase) => (
                  <ShowcaseCard key={showcase.slug} showcase={showcase} />
                ))}
              </div>
            </section>
          )}
        </>
      ) : (
        <div className="py-16 text-center">
          <p className="text-lg text-zinc-600 dark:text-zinc-400">
            No showcases published yet. Check back soon!
          </p>
        </div>
      )}

      {/* CTA */}
      <section className="mt-20 rounded-2xl bg-gradient-to-r from-emerald-500 to-teal-600 p-8 text-center text-white md:p-12">
        <h2 className="text-2xl font-bold md:text-3xl">Shipped something on SonicJS?</h2>
        <p className="mx-auto mt-4 max-w-xl text-emerald-100">
          Open a PR adding an MDX file to <code className="rounded bg-white/10 px-1.5 py-0.5">www/content/showcases/</code>{' '}
          or tell us in Discord — we&apos;ll add your showcase.
        </p>
        <div className="mt-6 flex flex-col items-center justify-center gap-4 sm:flex-row">
          <a
            href="https://github.com/SonicJs-Org/sonicjs"
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-2 rounded-lg bg-white px-6 py-3 font-semibold text-emerald-600 transition-colors hover:bg-emerald-50"
          >
            Open a PR
          </a>
          <a
            href="https://discord.gg/8bMy6bv3sZ"
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-2 rounded-lg border-2 border-white px-6 py-3 font-semibold text-white transition-colors hover:bg-white/10"
          >
            Join Discord
          </a>
        </div>
      </section>
    </div>
  )
}
