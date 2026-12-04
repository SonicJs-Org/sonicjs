import type { BlockDefinitions } from '../types/collection-config'

export type BlocksFieldConfig = {
  blocks: BlockDefinitions
  discriminator: string
}

type BlockValue = Record<string, unknown>

function isRecord(value: unknown): value is BlockValue {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

export function getBlocksFieldConfig(fieldOptions: unknown): BlocksFieldConfig | null {
  if (!isRecord(fieldOptions)) return null

  const itemsConfig = isRecord(fieldOptions.items) ? fieldOptions.items : null
  if (!itemsConfig || !isRecord(itemsConfig.blocks)) {
    return null
  }

  const discriminator = typeof itemsConfig.discriminator === 'string' && itemsConfig.discriminator
    ? itemsConfig.discriminator
    : 'blockType'

  return {
    blocks: itemsConfig.blocks as BlockDefinitions,
    discriminator
  }
}

function generateBlockId(): string {
  const bytes = new Uint8Array(6)
  crypto.getRandomValues(bytes)
  return 'blk_' + Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('')
}

export function parseBlocksValue(value: unknown, config: BlocksFieldConfig) {
  const errors: string[] = []
  let rawValue = value

  if (rawValue === null || rawValue === undefined || rawValue === '') {
    return { value: [] as BlockValue[], errors }
  }

  if (typeof rawValue === 'string') {
    try {
      rawValue = JSON.parse(rawValue)
    } catch {
      return { value: [] as BlockValue[], errors: ['Blocks value must be valid JSON'] }
    }
  }

  if (!Array.isArray(rawValue)) {
    return { value: [] as BlockValue[], errors: ['Blocks value must be an array'] }
  }

  const normalized: BlockValue[] = []
  const rawItems: unknown[] = rawValue

  rawItems.forEach((item, index) => {
    if (!isRecord(item)) {
      errors.push(`Block #${index + 1} must be an object`)
      return
    }

    let block: BlockValue
    if (item.blockType && isRecord(item.data)) {
      block = { [config.discriminator]: item.blockType, ...item.data }
    } else {
      if (!(config.discriminator in item)) {
        errors.push(`Block #${index + 1} is missing "${config.discriminator}"`)
      }
      block = item
    }

    // Preserve existing blockId or generate a stable one for new blocks
    if (!block.blockId) {
      block = { blockId: generateBlockId(), ...block }
    }

    normalized.push(block)
  })

  return { value: normalized, errors }
}
