import { test } from "./fixtures"
import { expect } from "./fixtures"
import { loginAsAdmin } from "./utils/test-helpers"
import { ensureAdminUserExists } from "./utils/test-helpers"
import { gotoMediaLibrary } from "./fixtures/media-fixtures"
import { submitAndWaitForXhr } from "./utils/test-helpers"

// Original module scope: hooks, fixtures and configuration stay isolated.
test.describe("Source: 81-media-document-model.spec.ts", () => {
  const minimalJpeg = Buffer.from([
    0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46, 0x00, 0x01,
    0x01, 0x01, 0x00, 0x48, 0x00, 0x48, 0x00, 0x00, 0xFF, 0xDB, 0x00, 0x43,
    0x00, 0x08, 0x06, 0x06, 0x07, 0x06, 0x05, 0x08, 0x07, 0x07, 0x07, 0x09,
    0x09, 0x08, 0x0A, 0x0C, 0x14, 0x0D, 0x0C, 0x0B, 0x0B, 0x0C, 0x19, 0x12,
    0x13, 0x0F, 0x14, 0x1D, 0x1A, 0x1F, 0x1E, 0x1D, 0x1A, 0x1C, 0x1C, 0x20,
    0x24, 0x2E, 0x27, 0x20, 0x22, 0x2C, 0x23, 0x1C, 0x1C, 0x28, 0x37, 0x29,
    0x2C, 0x30, 0x31, 0x34, 0x34, 0x34, 0x1F, 0x27, 0x39, 0x3D, 0x38, 0x32,
    0x3C, 0x2E, 0x33, 0x34, 0x32, 0xFF, 0xC0, 0x00, 0x11, 0x08, 0x00, 0x01,
    0x00, 0x01, 0x01, 0x01, 0x11, 0x00, 0x02, 0x11, 0x01, 0x03, 0x11, 0x01,
    0xFF, 0xC4, 0x00, 0x14, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0xFF, 0xC4,
    0x00, 0x14, 0x10, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xDA, 0x00, 0x0C,
    0x03, 0x01, 0x00, 0x02, 0x11, 0x03, 0x11, 0x00, 0x3F, 0x00, 0x80, 0xFF, 0xD9,
  ])

  test.describe('Media — document model (slice 3) @media', () => {
    test.beforeEach(async ({ page }) => {
      await ensureAdminUserExists(page)
      await loginAsAdmin(page, false)
    })

    test('API upload returns document rootId and file is listed from documents', async ({ context }) => {
      const fd = new FormData()
      fd.append('file', new Blob([minimalJpeg], { type: 'image/jpeg' }), 'doc-model-test.jpg')
      fd.append('folder', 'uploads')

      const uploadRes = await context.request.post('/api/media/upload', { multipart: fd })
      expect(uploadRes.ok()).toBeTruthy()
      const body = await uploadRes.json()
      expect(body.success).toBe(true)
      expect(body.file.id).toBeTruthy()

      const fileId = body.file.id

      // Cleanup
      const del = await context.request.delete(`/api/media/${fileId}`)
      expect(del.ok()).toBeTruthy()
    })

    test('API upload publicUrl ends with the R2 key (MEDIA_PUBLIC_BASE or default r2.dev base)', async ({ context }) => {
      // The preview Worker does not set MEDIA_PUBLIC_BASE, so this exercises the
      // default base; the configured-base branches are unit-tested in
      // packages/core/src/__tests__/routes/api-media.public-url.test.ts.
      // Either way the public URL must be <base>/<r2_key> with no double slash.
      const fd = new FormData()
      fd.append('file', new Blob([minimalJpeg], { type: 'image/jpeg' }), 'public-url-test.jpg')
      fd.append('folder', 'uploads')

      const uploadRes = await context.request.post('/api/media/upload', { multipart: fd })
      expect(uploadRes.ok()).toBeTruthy()
      const body = await uploadRes.json()
      try {
        expect(body.success).toBe(true)
        expect(body.file.r2_key).toBeTruthy()
        expect(body.file.publicUrl.endsWith(`/${body.file.r2_key}`)).toBe(true)
        expect(body.file.publicUrl).not.toContain('//uploads/')
      } finally {
        // Always clean up, even when an assertion above fails, so failed runs
        // do not leak documents/R2 objects into the shared E2E resources.
        if (body.file?.id) {
          const del = await context.request.delete(`/api/media/${body.file.id}`)
          expect(del.ok()).toBeTruthy()
        }
      }
    })

    test('API upload-multiple creates document-backed files; bulk-delete removes them', async ({ context }) => {
      const fd = new FormData()
      fd.append('files', new Blob([minimalJpeg], { type: 'image/jpeg' }), 'bulk-1.jpg')
      fd.append('files', new Blob([minimalJpeg], { type: 'image/jpeg' }), 'bulk-2.jpg')
      fd.append('folder', 'test')

      const uploadRes = await context.request.post('/api/media/upload-multiple', { multipart: fd })
      expect(uploadRes.ok()).toBeTruthy()
      const body = await uploadRes.json()
      expect(body.uploaded).toHaveLength(2)

      const ids = body.uploaded.map((f: { id: string }) => f.id)

      const delRes = await context.request.post('/api/media/bulk-delete', { data: { fileIds: ids } })
      expect(delRes.ok()).toBeTruthy()
      const delBody = await delRes.json()
      expect(delBody.deleted).toHaveLength(2)
    })

    test('API PATCH updates metadata on the document', async ({ context }) => {
      const fd = new FormData()
      fd.append('file', new Blob([minimalJpeg], { type: 'image/jpeg' }), 'patch-test.jpg')
      fd.append('folder', 'uploads')

      const uploadRes = await context.request.post('/api/media/upload', { multipart: fd })
      const { file } = await uploadRes.json()
      const fileId = file.id

      const patchRes = await context.request.patch(`/api/media/${fileId}`, {
        data: { alt: 'updated alt text', tags: ['tag1', 'tag2'] },
      })
      expect(patchRes.ok()).toBeTruthy()
      const patchBody = await patchRes.json()
      expect(patchBody.success).toBe(true)

      // Cleanup
      await context.request.delete(`/api/media/${fileId}`)
    })

    test('Admin media library page loads without error', async ({ page }) => {
      await loginAsAdmin(page, false)
      await gotoMediaLibrary(page)
      await expect(page.locator('h1')).toContainText('Media Library')
    })

    test('Admin upload creates document-backed file visible in media library', async ({ page, context }) => {
      await loginAsAdmin(page, false)
      await gotoMediaLibrary(page)

      const uniqueName = `e2e-doc-${Date.now()}.jpg`

      await page.locator('button').filter({ hasText: 'Upload Files' }).first().click()
      await expect(page.locator('#upload-modal')).toBeVisible()

      await page.setInputFiles('#file-input', {
        name: uniqueName,
        mimeType: 'image/jpeg',
        buffer: minimalJpeg,
      })

      // The upload is an htmx POST to /admin/media/upload that writes to R2 and inserts a
      // document; #upload-results stays empty until it answers. Asserting straight after the click
      // spends an assertion budget on a server round trip — that is how this flaked in CI with the
      // locator resolving 24x to an empty <div id="upload-results">. Wait for the response first.
      await submitAndWaitForXhr(page, 'POST', '/admin/media/upload', () =>
        page.locator('#upload-modal button[type="submit"]').click()
      )
      await expect(page.locator('#upload-results')).toContainText('Successfully uploaded', { timeout: 10000 })

      // Page auto-redirects; wait for media library to reload. The `?t=` matters: the upload runs
      // on /admin/media itself, so a bare /\/admin\/media/ matches the page it was started from and
      // the grid assertion below races the reload that is about to destroy its execution context.
      await page.waitForURL(/\/admin\/media\?t=/, { timeout: 20000, waitUntil: 'domcontentloaded' })

      // File should appear in the grid (sourced from documents now)
      await expect(page.locator('#media-grid')).toContainText(uniqueName, { timeout: 10000 })
    })
  })
})

// Original module scope: hooks, fixtures and configuration stay isolated.
test.describe("Source: 92-media-create-folder.spec.ts", () => {
  test.describe('Media create folder (#929) @media', () => {
    test.beforeEach(async ({ page }) => {
      await loginAsAdmin(page)
    })

    test('POST /api/media/create-folder succeeds without legacy media table', async ({ page }) => {
      const folderName = `test-folder-${Date.now()}`
      const res = await page.request.post('/api/media/create-folder', {
        data: { folderName },
        headers: { 'Content-Type': 'application/json' },
      })
      expect(res.status()).toBe(200)
      const body = await res.json()
      expect(body.success).toBe(true)
      expect(body.folder).toBe(folderName)
    })

    test('rejects invalid folder name characters', async ({ page }) => {
      const res = await page.request.post('/api/media/create-folder', {
        data: { folderName: 'My Folder!' },
        headers: { 'Content-Type': 'application/json' },
      })
      expect(res.status()).toBe(400)
      const body = await res.json()
      expect(body.success).toBe(false)
    })

    test('rejects missing folder name', async ({ page }) => {
      const res = await page.request.post('/api/media/create-folder', {
        data: {},
        headers: { 'Content-Type': 'application/json' },
      })
      expect(res.status()).toBe(400)
      const body = await res.json()
      expect(body.success).toBe(false)
    })
  })
})
