import { Hono } from 'hono'
import { requireAuth, requireRole, logActivity, AuthManager } from '../middleware'
import { sanitizeInput } from '../utils/sanitize'
import { renderProfilePage, renderAvatarImage, type UserProfile, type ProfilePageData } from '../templates/pages/admin-profile.template'
import { renderAlert } from '../templates/components/alert.template'
import { renderActivityLogsPage, type ActivityLogsPageData, type ActivityLog } from '../templates/pages/admin-activity-logs.template'
import { renderActiveCheckbox, renderUserEditPage, renderWasActive, type UserEditPageData, type UserEditData, type UserProfileData } from '../templates/pages/admin-user-edit.template'
import { renderUserNewPage, type UserNewPageData } from '../templates/pages/admin-user-new.template'
import { renderUsersListPage, type UsersListPageData, type User } from '../templates/pages/admin-users-list.template'
import type { Bindings, Variables } from '../app'
import { getUserProfileConfig, getRegistrationFields, renderCustomProfileSection, getCustomData, saveCustomData, extractCustomFieldsFromForm, sanitizeCustomData, validateCustomData, readProfileData, writeProfileData } from '../plugins/core-plugins/user-profiles'
import { TenantService, VALID_MEMBER_ROLES } from '../plugins/core-plugins/multi-tenant-plugin/services/tenant-service'
import { RbacService } from '../services/rbac'
import { syncCredentialPassword } from '../auth/credential-account'
import { MAX_PASSWORD_LENGTH } from '../services/auth-validation'
import { ensureAccessValidAfterColumn, ensureTwoFactorRequiredColumn } from '../services/migrations'
import { cancelPendingSignIns, endUserAccess, nextAccessStart } from '../auth/account-status'

/** Stops the link that was sent, while the invitee can still be invited again. Stays NULL without an invitation. */
const WITHDRAWN_INVITATION = `invitation_token || '-' || hex(randomblob(16))`

const userRoutes = new Hono<{ Bindings: Bindings; Variables: Variables }>()

// Apply authentication middleware to all routes
userRoutes.use('*', requireAuth())

// Enforce admin-only access on user management routes
userRoutes.use('/users/*', requireRole(['admin']))
userRoutes.use('/users', requireRole(['admin']))
userRoutes.use('/invite-user', requireRole(['admin']))
userRoutes.use('/resend-invitation/*', requireRole(['admin']))
userRoutes.use('/cancel-invitation/*', requireRole(['admin']))
userRoutes.use('/activity-logs', requireRole(['admin']))
userRoutes.use('/activity-logs/*', requireRole(['admin']))

// Redirect /admin to /admin/content
userRoutes.get('/', (c) => {
  return c.redirect('/admin/dashboard')
})

// Timezone options for profile form
const TIMEZONES = [
  { value: 'UTC', label: 'UTC' },
  { value: 'America/New_York', label: 'Eastern Time' },
  { value: 'America/Chicago', label: 'Central Time' },
  { value: 'America/Denver', label: 'Mountain Time' },
  { value: 'America/Los_Angeles', label: 'Pacific Time' },
  { value: 'Europe/London', label: 'London' },
  { value: 'Europe/Paris', label: 'Paris' },
  { value: 'Europe/Berlin', label: 'Berlin' },
  { value: 'Asia/Tokyo', label: 'Tokyo' },
  { value: 'Asia/Shanghai', label: 'Shanghai' },
  { value: 'Australia/Sydney', label: 'Sydney' }
]

// Language options for profile form
const LANGUAGES = [
  { value: 'en', label: 'English' },
  { value: 'es', label: 'Spanish' },
  { value: 'fr', label: 'French' },
  { value: 'de', label: 'German' },
  { value: 'it', label: 'Italian' },
  { value: 'pt', label: 'Portuguese' },
  { value: 'ja', label: 'Japanese' },
  { value: 'ko', label: 'Korean' },
  { value: 'zh', label: 'Chinese' }
]

async function fetchRoleOptions(db: any): Promise<Array<{ value: string; label: string }>> {
  const roles = await new RbacService(db).getRoles()
  return roles.map((r) => ({ value: r.id, label: r.display_name }))
}

/**
 * GET /admin/profile - Show user profile page
 */
userRoutes.get('/profile', async (c) => {
  const user = c.get('user')
  const db = c.env.DB

  try {
    // Get user profile data
    const userStmt = db.prepare(`
      SELECT id, email, first_name, last_name, phone, bio, avatar,
             timezone, language, theme, email_notifications, two_factor_enabled,
             role, created_at, last_login_at
      FROM auth_user
      WHERE id = ? AND is_active = 1
    `)
    
    const userProfile = await userStmt.bind(user!.userId).first() as any

    if (!userProfile) {
      return c.json({ error: 'User not found' }, 404)
    }

    // Convert to UserProfile interface
    const profile: UserProfile = {
      id: userProfile.id,
      email: userProfile.email,
      first_name: userProfile.first_name || '',
      last_name: userProfile.last_name || '',
      phone: userProfile.phone,
      bio: userProfile.bio,
      avatar_url: userProfile.avatar,
      timezone: userProfile.timezone || 'UTC',
      language: userProfile.language || 'en',
      theme: userProfile.theme || 'dark',
      email_notifications: Boolean(userProfile.email_notifications),
      two_factor_enabled: Boolean(userProfile.two_factor_enabled),
      role: userProfile.role,
      created_at: userProfile.created_at,
      last_login_at: userProfile.last_login_at
    }

    // Get custom profile data
    const customData = await getCustomData(db, user!.userId)
    const profileConfig = getUserProfileConfig()
    const customProfileFieldsHtml = renderCustomProfileSection(profileConfig, customData)

    const pageData: ProfilePageData = {
      profile,
      timezones: TIMEZONES,
      languages: LANGUAGES,
      customProfileFieldsHtml,
      user: {
        name: `${profile.first_name} ${profile.last_name}`.trim() || user!.email,
        email: user!.email,
        role: user!.role
      }
    }

    return c.html(renderProfilePage(pageData))
  } catch (error) {
    console.error('Profile page error:', error)
    
    const pageData: ProfilePageData = {
      profile: {} as UserProfile,
      timezones: TIMEZONES,
      languages: LANGUAGES,
      error: 'Failed to load profile. Please try again.',
      user: {
        name: user!.email,
        email: user!.email,
        role: user!.role
      }
    }

    return c.html(renderProfilePage(pageData))
  }
})

/**
 * PUT /admin/profile - Update user profile
 */
userRoutes.put('/profile', async (c) => {
  const user = c.get('user')
  const db = c.env.DB

  try {
    const formData = await c.req.formData()

    // Sanitize all user inputs to prevent XSS attacks
    const firstName = sanitizeInput(formData.get('first_name')?.toString())
    const lastName = sanitizeInput(formData.get('last_name')?.toString())
    const email = formData.get('email')?.toString()?.trim().toLowerCase() || ''
    const phone = sanitizeInput(formData.get('phone')?.toString()) || null
    const bio = sanitizeInput(formData.get('bio')?.toString()) || null
    const timezone = formData.get('timezone')?.toString() || 'UTC'
    const language = formData.get('language')?.toString() || 'en'
    const emailNotifications = formData.get('email_notifications') === '1'

    // Validate required fields
    if (!firstName || !lastName || !email) {
      return c.html(renderAlert({
        type: 'error',
        message: 'First name, last name, and email are required.',
        dismissible: true
      }))
    }

    // Validate email format
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/
    if (!emailRegex.test(email)) {
      return c.html(renderAlert({ 
        type: 'error', 
        message: 'Please enter a valid email address.',
        dismissible: true 
      }))
    }

    // Check if email is taken by another user
    const checkStmt = db.prepare(`
      SELECT id FROM auth_user
      WHERE email = ? AND id != ? AND is_active = 1
    `)
    const existingUser = await checkStmt.bind(email, user!.userId).first()

    if (existingUser) {
      return c.html(renderAlert({
        type: 'error',
        message: 'Email is already taken by another user.',
        dismissible: true
      }))
    }

    // Update user profile
    const updateStmt = db.prepare(`
      UPDATE auth_user SET
        first_name = ?, last_name = ?, email = ?,
        phone = ?, bio = ?, timezone = ?, language = ?,
        email_notifications = ?, updated_at = ?,
        password_reset_token = CASE WHEN email <> ? THEN NULL ELSE password_reset_token END
      WHERE id = ?
    `)

    await updateStmt.bind(
      firstName, lastName, email,
      phone, bio, timezone, language,
      emailNotifications ? 1 : 0, Date.now(),
      email, // a link sent to the old address stops working
      user!.userId
    ).run()

    // Save custom profile fields
    const profileConfig = getUserProfileConfig()
    if (profileConfig) {
      const rawCustom = extractCustomFieldsFromForm(formData, profileConfig)
      const sanitized = sanitizeCustomData(rawCustom, profileConfig)
      const validation = validateCustomData(sanitized, profileConfig)
      if (!validation.valid) {
        const errorMessages = Object.values(validation.errors).join(', ')
        return c.html(renderAlert({ type: 'error', message: errorMessages, dismissible: true }), 400)
      }
      await saveCustomData(db, user!.userId, sanitized)
    }

    // Log the activity
    await logActivity(
      db, user!.userId, 'profile.update', 'users', user!.userId,
      { fields: ['first_name', 'last_name', 'email', 'phone', 'bio', 'timezone', 'language', 'email_notifications'] },
      c.req.header('x-forwarded-for') || c.req.header('cf-connecting-ip'),
      c.req.header('user-agent')
    )

    return c.html(renderAlert({
      type: 'success', 
      message: 'Profile updated successfully!',
      dismissible: true 
    }))

  } catch (error) {
    console.error('Profile update error:', error)
    return c.html(renderAlert({ 
      type: 'error', 
      message: 'Failed to update profile. Please try again.',
      dismissible: true 
    }))
  }
})

/**
 * POST /admin/profile/avatar - Upload user avatar
 */
userRoutes.post('/profile/avatar', async (c) => {
  const user = c.get('user')
  const db = c.env.DB

  try {
    const formData = await c.req.formData()
    const avatarFile = formData.get('avatar') as File | null

    if (!avatarFile || typeof avatarFile === 'string' || !avatarFile.name) {
      return c.html(renderAlert({
        type: 'error',
        message: 'Please select an image file.',
        dismissible: true
      }))
    }

    // Validate file type
    const allowedTypes = ['image/jpeg', 'image/png', 'image/gif', 'image/webp']
    if (!allowedTypes.includes(avatarFile.type)) {
      return c.html(renderAlert({ 
        type: 'error', 
        message: 'Please upload a valid image file (JPEG, PNG, GIF, or WebP).',
        dismissible: true 
      }))
    }

    // Validate file size (5MB max)
    const maxSize = 5 * 1024 * 1024
    if (avatarFile.size > maxSize) {
      return c.html(renderAlert({ 
        type: 'error', 
        message: 'Image file must be smaller than 5MB.',
        dismissible: true 
      }))
    }

    // For now, we'll simulate storing the avatar
    // In a real implementation, you'd upload to cloud storage (R2, S3, etc.)
    const avatarUrl = `/uploads/avatars/${user!.userId}-${Date.now()}.${avatarFile.type.split('/')[1]}`

    // Update user avatar URL in database
    const updateStmt = db.prepare(`
      UPDATE auth_user SET avatar = ?, updated_at = ?
      WHERE id = ?
    `)

    await updateStmt.bind(avatarUrl, Date.now(), user!.userId).run()

    // Get updated user data to render the avatar
    const userStmt = db.prepare(`
      SELECT first_name, last_name FROM auth_user WHERE id = ?
    `)
    const userData = await userStmt.bind(user!.userId).first() as any

    // Log the activity
    await logActivity(
      db, user!.userId, 'profile.avatar_update', 'users', user!.userId,
      { avatar_url: avatarUrl },
      c.req.header('x-forwarded-for') || c.req.header('cf-connecting-ip'),
      c.req.header('user-agent')
    )

    // Return both the alert message and the updated avatar image using HTMX out-of-band swap
    const alertHtml = renderAlert({
      type: 'success',
      message: 'Profile picture updated successfully!',
      dismissible: true
    })

    // Add timestamp to avatar URL to bust cache
    const avatarUrlWithCache = `${avatarUrl}?t=${Date.now()}`
    const avatarImageHtml = renderAvatarImage(avatarUrlWithCache, userData.first_name, userData.last_name)

    // Use hx-swap-oob to update the avatar image container
    const avatarImageWithOob = avatarImageHtml.replace(
      'id="avatar-image-container"',
      'id="avatar-image-container" hx-swap-oob="true"'
    )

    return c.html(alertHtml + avatarImageWithOob)

  } catch (error) {
    console.error('Avatar upload error:', error)
    return c.html(renderAlert({ 
      type: 'error', 
      message: 'Failed to upload profile picture. Please try again.',
      dismissible: true 
    }))
  }
})

/**
 * POST /admin/profile/password - Change user password
 */
userRoutes.post('/profile/password', async (c) => {
  const user = c.get('user')
  const db = c.env.DB

  try {
    const formData = await c.req.formData()
    
    const currentPassword = formData.get('current_password')?.toString() || ''
    const newPassword = formData.get('new_password')?.toString() || ''
    const confirmPassword = formData.get('confirm_password')?.toString() || ''

    // Validate input
    if (!currentPassword || !newPassword || !confirmPassword) {
      return c.html(renderAlert({ 
        type: 'error', 
        message: 'All password fields are required.',
        dismissible: true 
      }))
    }

    if (newPassword !== confirmPassword) {
      return c.html(renderAlert({ 
        type: 'error', 
        message: 'New passwords do not match.',
        dismissible: true 
      }))
    }

    if (newPassword.length < 8) {
      return c.html(renderAlert({ 
        type: 'error', 
        message: 'New password must be at least 8 characters long.',
        dismissible: true 
      }))
    }
    if (newPassword.length > MAX_PASSWORD_LENGTH) {
      return c.html(renderAlert({
        type: 'error',
        message: `New password must be at most ${MAX_PASSWORD_LENGTH} characters long.`,
        dismissible: true
      }))
    }

    // Get current user data
    const userStmt = db.prepare(`
      SELECT password_hash FROM auth_user WHERE id = ? AND is_active = 1
    `)
    const userData = await userStmt.bind(user!.userId).first() as any

    if (!userData) {
      return c.html(renderAlert({ 
        type: 'error', 
        message: 'User not found.',
        dismissible: true 
      }))
    }

    // Verify current password
    const validPassword = await AuthManager.verifyPassword(currentPassword, userData.password_hash)
    if (!validPassword) {
      return c.html(renderAlert({ 
        type: 'error', 
        message: 'Current password is incorrect.',
        dismissible: true 
      }))
    }

    // Hash new password
    const newPasswordHash = await AuthManager.hashPassword(newPassword)

    // Store old password in history
    const historyStmt = db.prepare(`
      INSERT INTO auth_password_history (id, user_id, password_hash, created_at)
      VALUES (?, ?, ?, ?)
    `)
    await historyStmt.bind(
      crypto.randomUUID(),
      user!.userId,
      userData.password_hash,
      Date.now()
    ).run()

    // Update user password (and the credential row Better Auth signs in with)
    const [changed] = await db.batch([
      db.prepare(`
        UPDATE auth_user SET password_hash = ?, password_reset_token = NULL, updated_at = ?
        WHERE id = ? AND is_active = 1 AND password_hash IS ?
      `).bind(newPasswordHash, Date.now(), user!.userId, userData.password_hash),
      ...syncCredentialPassword(db, user!.userId, newPasswordHash),
    ])
    // Deactivated, or given another password, while this one was being hashed.
    if (changed?.meta?.changes === 0) throw new Error('the account changed meanwhile')

    // Log the activity
    await logActivity(
      db, user!.userId, 'profile.password_change', 'users', user!.userId,
      null,
      c.req.header('x-forwarded-for') || c.req.header('cf-connecting-ip'),
      c.req.header('user-agent')
    )

    return c.html(renderAlert({ 
      type: 'success', 
      message: 'Password updated successfully!',
      dismissible: true 
    }))

  } catch (error) {
    console.error('Password change error:', error)
    return c.html(renderAlert({ 
      type: 'error', 
      message: 'Failed to update password. Please try again.',
      dismissible: true 
    }))
  }
})

/**
 * GET /admin/users - List all users
 * Returns HTML for browser requests and JSON for API requests
 * Note: Already protected by requireAuth() and requireRole(['admin', 'editor'])
 */
userRoutes.get('/users', async (c) => {
  const db = c.env.DB
  const user = c.get('user')

  try {
    // Get pagination parameters
    const page = parseInt(c.req.query('page') || '1')
    const limit = parseInt(c.req.query('limit') || '20')
    const search = c.req.query('search') || ''
    const roleFilter = c.req.query('role') || ''
    const statusFilter = c.req.query('status') || 'active'
    const offset = (page - 1) * limit

    // Build search query
    let whereClause = ''
    let params: any[] = []

    // Handle status filter
    if (statusFilter === 'active') {
      whereClause = 'WHERE u.is_active = 1'
    } else if (statusFilter === 'inactive') {
      whereClause = 'WHERE u.is_active = 0'
    } else {
      // 'all' - no filter
      whereClause = 'WHERE 1=1'
    }

    if (search) {
      whereClause += ' AND (u.first_name LIKE ? OR u.last_name LIKE ? OR u.email LIKE ?)'
      const searchParam = `%${search}%`
      params.push(searchParam, searchParam, searchParam)
    }

    if (roleFilter) {
      whereClause += ' AND u.role = ?'
      params.push(roleFilter)
    }

    // Get users. Older installs may be missing two_factor_enabled (added to migration 0001 after
    // the DB was created). Try with the column first; self-heal and retry without it on failure
    // so both the HTML and JSON response paths degrade gracefully instead of throwing a 500.
    const buildUsersQuery = (withTwoFactor: boolean) => `
      SELECT u.id, u.email, u.first_name, u.last_name,
             u.role, u.avatar, u.created_at, u.last_login_at, u.updated_at,
             u.email_verified${withTwoFactor ? ', u.two_factor_enabled' : ''}, u.is_active
      FROM auth_user u
      ${whereClause}
      ORDER BY u.created_at DESC
      LIMIT ? OFFSET ?
    `
    let usersData: any[]
    try {
      const { results } = await db.prepare(buildUsersQuery(true)).bind(...params, limit, offset).all()
      usersData = results
    } catch {
      // Column absent on this install — self-heal and retry without it.
      await ensureTwoFactorRequiredColumn(db)
      const { results } = await db.prepare(buildUsersQuery(false)).bind(...params, limit, offset).all()
      usersData = results
    }

    // Get total count
    const countStmt = db.prepare(`
      SELECT COUNT(*) as total FROM auth_user u ${whereClause}
    `)
    const countResult = await countStmt.bind(...params).first() as any
    const totalUsers = countResult?.total || 0

    // Log the activity
    await logActivity(
      db, user!.userId, 'users.list_view', 'users', undefined,
      { search, page, limit },
      c.req.header('x-forwarded-for') || c.req.header('cf-connecting-ip'),
      c.req.header('user-agent')
    )

    // Check if this is an API request (accept header contains 'application/json')
    const acceptHeader = c.req.header('accept') || ''
    const isApiRequest = acceptHeader.includes('application/json')

    if (isApiRequest) {
      // Return JSON for API requests
      return c.json({
        users: usersData || [],
        pagination: {
          page,
          limit,
          total: totalUsers,
          pages: Math.ceil(totalUsers / limit)
        }
      })
    }

    // Return HTML for browser requests
    const users: User[] = (usersData || []).map((u: any) => ({
      id: u.id,
      email: u.email,
      firstName: u.first_name || '',
      lastName: u.last_name || '',
      role: u.role,
      avatar: u.avatar,
      isActive: Boolean(u.is_active),
      lastLoginAt: u.last_login_at,
      createdAt: u.created_at,
      updatedAt: u.updated_at,
      formattedLastLogin: u.last_login_at ? new Date(u.last_login_at).toLocaleDateString() : undefined,
      formattedCreatedAt: new Date(u.created_at).toLocaleDateString()
    }))

    const successMessage = c.req.query('success') || undefined

    const pageData: UsersListPageData = {
      users,
      currentPage: page,
      totalPages: Math.ceil(totalUsers / limit),
      totalUsers,
      searchFilter: search,
      roleFilter,
      statusFilter,
      success: successMessage,
      pagination: {
        currentPage: page,
        totalPages: Math.ceil(totalUsers / limit),
        totalItems: totalUsers,
        itemsPerPage: limit,
        startItem: offset + 1,
        endItem: Math.min(offset + limit, totalUsers),
        baseUrl: '/admin/users'
      },
      user: {
        name: user!.email.split('@')[0] || user!.email,
        email: user!.email,
        role: user!.role
      },
      version: c.get('appVersion')
    }

    return c.html(renderUsersListPage(pageData))

  } catch (error) {
    console.error('Users list error:', error)

    const acceptHeader = c.req.header('accept') || ''
    const isApiRequest = acceptHeader.includes('application/json')

    if (isApiRequest) {
      return c.json({ error: 'Failed to load users' }, 500)
    }

    // Render the full page with the error so the layout and CSS are preserved.
    // Bare renderAlert() returns an unstyled fragment; when HTMX swaps it into hx-target="body"
    // the page loses all CSS and the alert's SVG icon renders at browser-default size (~300 px),
    // appearing as a large black circle.
    // HTMX 2.x does not swap non-2xx responses by default; return 200 so the full-page error
    // is actually displayed when a filter/search triggers the failure.
    const isHtmxRequest = c.req.header('hx-request') === 'true'
    const errorStatus = isHtmxRequest ? 200 : 500
    try {
      const errorPageData: UsersListPageData = {
        users: [],
        currentPage: 1,
        totalPages: 0,
        totalUsers: 0,
        statusFilter: 'active',
        error: 'Failed to load users. Please try again.',
        pagination: {
          currentPage: 1,
          totalPages: 0,
          totalItems: 0,
          itemsPerPage: 20,
          startItem: 0,
          endItem: 0,
          baseUrl: '/admin/users',
        },
        user: {
          name: user!.email.split('@')[0] || user!.email,
          email: user!.email,
          role: user!.role,
        },
      }
      return c.html(renderUsersListPage(errorPageData), errorStatus)
    } catch {
      // Last-resort fallback if the page template itself throws.
      return c.html(renderAlert({
        type: 'error',
        message: 'Failed to load users. Please try again.',
        dismissible: true
      }), errorStatus)
    }
  }
})

/**
 * GET /admin/users/new - Show new user creation page
 */
userRoutes.get('/users/new', async (c) => {
  const user = c.get('user')

  try {
    const db = c.env.DB
    const profileConfig = getUserProfileConfig()
    const upRow = profileConfig
      ? await db.prepare(
          `SELECT 1 FROM documents WHERE type_id = 'plugin' AND slug = 'user-profiles'
             AND q_plugin_status = 'active' AND is_current_draft = 1 AND deleted_at IS NULL`
        ).first().catch(() => null)
      : null
    const regFieldNames = profileConfig?.registrationFields ?? []
    const regFields = profileConfig && upRow
      ? (regFieldNames.length > 0 ? profileConfig.fields.filter(f => regFieldNames.includes(f.name)) : profileConfig.fields)
      : []
    const registrationFieldsHtml = regFields.length > 0
      ? renderCustomProfileSection({ fields: regFields }, {})
      : undefined

    const roles = await fetchRoleOptions(db)

    const pageData: UserNewPageData = {
      roles,
      registrationFieldsHtml,
      user: {
        name: user!.email.split('@')[0] || user!.email,
        email: user!.email,
        role: user!.role
      }
    }

    return c.html(renderUserNewPage(pageData))
  } catch (error) {
    console.error('User new page error:', error)

    return c.html(renderAlert({
      type: 'error',
      message: 'Failed to load user creation page. Please try again.',
      dismissible: true
    }), 500)
  }
})

/**
 * POST /admin/users/new - Create new user
 */
userRoutes.post('/users/new', async (c) => {
  const db = c.env.DB
  const user = c.get('user')

  try {
    const formData = await c.req.formData()

    // Sanitize all user inputs to prevent XSS attacks
    const firstName = sanitizeInput(formData.get('first_name')?.toString())
    const lastName = sanitizeInput(formData.get('last_name')?.toString())
    const email = formData.get('email')?.toString()?.trim().toLowerCase() || ''
    const phone = sanitizeInput(formData.get('phone')?.toString()) || null
    const bio = sanitizeInput(formData.get('bio')?.toString()) || null
    const roleInput = formData.get('role')?.toString() || ''
    const validRoles = (await new RbacService(db).getRoles()).map((r) => r.id)
    const role = validRoles.includes(roleInput) ? roleInput : (validRoles[0] ?? 'admin')
    const password = formData.get('password')?.toString() || ''
    const confirmPassword = formData.get('confirm_password')?.toString() || ''
    const isActive = formData.get('is_active') === '1'
    const emailVerified = formData.get('email_verified') === '1'

    // Validate + extract registration profile fields (if profile plugin is configured)
    const profileConfig = getUserProfileConfig()
    const regFieldNames = profileConfig?.registrationFields ?? []
    const regFields = profileConfig
      ? (regFieldNames.length > 0 ? profileConfig.fields.filter(f => regFieldNames.includes(f.name)) : profileConfig.fields)
      : []
    let sanitizedRegistrationCustom: Record<string, any> | null = null
    if (regFields.length > 0) {
      const rawCustom = extractCustomFieldsFromForm(formData, { fields: regFields })
      const sanitized = sanitizeCustomData(rawCustom, profileConfig!)
      const validation = validateCustomData(sanitized, profileConfig!)
      if (!validation.valid) {
        const errorMessages = Object.values(validation.errors).join(', ')
        return c.html(renderAlert({ type: 'error', message: errorMessages, dismissible: true }), 400)
      }
      sanitizedRegistrationCustom = sanitized
    }

    // Validate required fields
    if (!firstName || !lastName || !email || !password) {
      return c.html(renderAlert({
        type: 'error',
        message: 'First name, last name, email, and password are required.',
        dismissible: true
      }))
    }

    // Validate email format
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/
    if (!emailRegex.test(email)) {
      return c.html(renderAlert({
        type: 'error',
        message: 'Please enter a valid email address.',
        dismissible: true
      }))
    }

    // Validate password
    if (password.length < 8) {
      return c.html(renderAlert({
        type: 'error',
        message: 'Password must be at least 8 characters long.',
        dismissible: true
      }))
    }
    if (password.length > MAX_PASSWORD_LENGTH) {
      return c.html(renderAlert({
        type: 'error',
        message: `Password must be at most ${MAX_PASSWORD_LENGTH} characters long.`,
        dismissible: true
      }))
    }

    if (password !== confirmPassword) {
      return c.html(renderAlert({
        type: 'error',
        message: 'Passwords do not match.',
        dismissible: true
      }))
    }

    // Check if email is already taken
    const checkStmt = db.prepare(`
      SELECT id FROM auth_user
      WHERE email = ?
    `)
    const existingUser = await checkStmt.bind(email).first()

    if (existingUser) {
      return c.html(renderAlert({
        type: 'error',
        message: 'Email is already taken.',
        dismissible: true
      }))
    }

    // Hash password
    const passwordHash = await AuthManager.hashPassword(password)

    // Create user (with auth_account credential row for Better Auth sign-in)
    const userId = crypto.randomUUID()
    const nowMs = Date.now()
    const nowSec = Math.floor(nowMs / 1000)

    await db.batch([
      db.prepare(`
        INSERT INTO auth_user (
          id, email, first_name, last_name, phone, bio,
          password_hash, role, is_active, email_verified, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).bind(
        userId, email, firstName, lastName, phone, bio,
        passwordHash, role, isActive ? 1 : 0, emailVerified ? 1 : 0,
        nowMs, nowMs
      ),
      db.prepare(`INSERT OR IGNORE INTO auth_account (id, user_id, account_id, provider_id, password, created_at, updated_at)
        VALUES (?, ?, ?, 'credential', ?, ?, ?)`)
        .bind(`cred-${userId}`, userId, userId, passwordHash, nowSec, nowSec),
    ])

    // Save registration profile fields if profile plugin is configured
    if (sanitizedRegistrationCustom !== null && Object.keys(sanitizedRegistrationCustom).length > 0) {
      await writeProfileData(db, userId, { custom: sanitizedRegistrationCustom }, user!.userId)
    }

    // Log the activity
    await logActivity(
      db, user!.userId, 'user!.create', 'users', userId,
      { email, role },
      c.req.header('x-forwarded-for') || c.req.header('cf-connecting-ip'),
      c.req.header('user-agent')
    )

    // Redirect to user list (use HX-Redirect for HTMX requests)
    c.header('HX-Redirect', '/admin/users?success=User created successfully')
    return c.body(null, 200)

  } catch (error) {
    console.error('User creation error:', error)
    return c.html(renderAlert({
      type: 'error',
      message: 'Failed to create user!. Please try again.',
      dismissible: true
    }))
  }
})

/**
 * GET /admin/users/:id - Get user by ID
 * Note: This endpoint returns users regardless of is_active status for admin purposes
 */
userRoutes.get('/users/:id', async (c) => {
  // Check if this is actually the edit route
  if (c.req.path.endsWith('/edit')) {
    return c.notFound()
  }

  const db = c.env.DB
  const user = c.get('user')
  const userId = c.req.param('id')

  try {
    // Get user data (including inactive users for admin access)
    const userStmt = db.prepare(`
      SELECT id, email, first_name, last_name, phone, bio, avatar,
             role, is_active, email_verified, two_factor_enabled, created_at, last_login_at
      FROM auth_user
      WHERE id = ?
    `)

    const userRecord = await userStmt.bind(userId).first() as any

    if (!userRecord) {
      return c.json({ error: 'User not found' }, 404)
    }

    // Log the activity
    await logActivity(
      db, user!.userId, 'user!.view', 'users', userId,
      null,
      c.req.header('x-forwarded-for') || c.req.header('cf-connecting-ip'),
      c.req.header('user-agent')
    )

    return c.json({
      user: {
        id: userRecord.id,
        email: userRecord.email,
        first_name: userRecord.first_name,
        last_name: userRecord.last_name,
        phone: userRecord.phone,
        bio: userRecord.bio,
        avatar_url: userRecord.avatar,
        role: userRecord.role,
        is_active: userRecord.is_active,
        email_verified: userRecord.email_verified,
        two_factor_enabled: userRecord.two_factor_enabled,
        created_at: userRecord.created_at,
        last_login_at: userRecord.last_login_at
      }
    })

  } catch (error) {
    console.error('User fetch error:', error)
    return c.json({ error: 'Failed to fetch user' }, 500)
  }
})

/**
 * GET /admin/users/:id/edit - Show user edit page
 */
userRoutes.get('/users/:id/edit', async (c) => {
  const db = c.env.DB
  const user = c.get('user')
  const userId = c.req.param('id')

  try {
    // Get user data (removed bio - now in profile)
    // two_factor_required (migration 0007) drives the Two-Factor Recovery panel.
    // ensureTwoFactorRequiredColumn() adds it from the bootstrap path and from the two-factor
    // plugin's onBoot, but neither is guaranteed to have run on this isolate: bootstrap is behind
    // a 24h KV marker, and plugin onBoot does not run under `config.plugins.disableAll`. SQLite
    // rejects the WHOLE statement for one unknown column, so naming it unconditionally turns a
    // missing ALTER into a 500 on the user edit page. Self-heal, then retry.
    const selectUserToEdit = (withRequired: boolean) => db.prepare(`
      SELECT id, email, first_name, last_name, phone, avatar,
             role, is_active, email_verified, two_factor_enabled${withRequired ? ', two_factor_required' : ''},
             created_at, last_login_at
      FROM auth_user
      WHERE id = ?
    `).bind(userId).first() as Promise<any>

    let userToEdit: any
    try {
      userToEdit = await selectUserToEdit(true)
    } catch (e) {
      console.warn('[admin-users] two_factor_required unavailable; attempting self-heal', e)
      await ensureTwoFactorRequiredColumn(db)
      // Still missing (the ALTER itself failed) → render without it. The recovery panel degrades
      // to "not required", which is the pre-0007 behaviour, rather than losing the whole page.
      userToEdit = await selectUserToEdit(true).catch(() => selectUserToEdit(false))
    }

    if (!userToEdit) {
      return c.html(renderAlert({
        type: 'error',
        message: 'User not found',
        dismissible: true
      }), 404)
    }

    // Get user profile data (backed by the user_profile document)
    const profileData = await readProfileData(db, userId)
    const hasProfile = profileData.displayName != null ||
      Object.keys(profileData.custom).length > 0

    // Convert profile to UserProfileData interface
    const profile: UserProfileData | undefined = hasProfile ? {
      displayName: profileData.displayName ?? undefined,
    } : undefined

    // Custom profile data lives under data.custom
    const customData: Record<string, any> = profileData.custom
    const profileConfig = getUserProfileConfig()
    const customProfileFieldsHtml = renderCustomProfileSection(profileConfig, customData)

    // Convert to UserEditData interface
    const editData: UserEditData = {
      id: userToEdit.id,
      email: userToEdit.email,
      firstName: userToEdit.first_name || '',
      lastName: userToEdit.last_name || '',
      phone: userToEdit.phone,
      avatarUrl: userToEdit.avatar,
      role: userToEdit.role,
      isActive: Boolean(userToEdit.is_active),
      emailVerified: Boolean(userToEdit.email_verified),
      twoFactorEnabled: Boolean(userToEdit.two_factor_enabled),
      twoFactorRequired: Boolean(userToEdit.two_factor_required),
      createdAt: userToEdit.created_at,
      lastLoginAt: userToEdit.last_login_at,
      profile
    }

    // User-profiles plugin active in DB?
    const upRow = await db.prepare(
      `SELECT 1 FROM documents WHERE type_id = 'plugin' AND slug = 'user-profiles'
         AND q_plugin_status = 'active' AND is_current_draft = 1 AND deleted_at IS NULL`
    ).first().catch(() => null)

    // Multi-tenant plugin active? Fetch memberships inline for the matrix section.
    const mtRow = await db.prepare(
      `SELECT 1 FROM documents WHERE type_id = 'plugin' AND slug = 'multi-tenant'
         AND q_plugin_status = 'active' AND is_current_draft = 1 AND deleted_at IS NULL`
    ).first().catch(() => null)

    let tenantMemberships: UserEditPageData['tenantMemberships']
    if (mtRow) {
      const svc = new TenantService(db)
      const [memberships, allTenants] = await Promise.all([
        svc.listUserMemberships(userId),
        svc.listTenants(),
      ])
      const memberSlugs = new Set(memberships.map((m) => m.slug))
      tenantMemberships = {
        memberships,
        availableTenants: allTenants
          .filter((t) => t.status === 'active' && !memberSlugs.has(t.slug))
          .map((t) => ({ slug: t.slug, name: t.name })),
        memberRoles: [...VALID_MEMBER_ROLES],
      }
    }

    const queryMessage = c.req.query('message')
    const queryType = c.req.query('type') === 'error' ? 'error' : 'success'

    const roles = await fetchRoleOptions(db)

    const pageData: UserEditPageData = {
      userToEdit: editData,
      roles,
      hasProfilePlugin: profileConfig !== null && upRow !== null,
      customProfileFieldsHtml,
      tenantMemberships,
      ...(queryMessage && queryType === 'error' ? { error: queryMessage } : {}),
      ...(queryMessage && queryType === 'success' ? { success: queryMessage } : {}),
      user: {
        name: user!.email.split('@')[0] || user!.email,
        email: user!.email,
        role: user!.role
      }
    }

    return c.html(renderUserEditPage(pageData))
  } catch (error) {
    console.error('User edit page error:', error)

    return c.html(renderAlert({
      type: 'error',
      message: 'Failed to load user. Please try again.',
      dismissible: true
    }), 500)
  }
})

/**
 * PUT /admin/users/:id - Update user
 */
userRoutes.put('/users/:id', async (c) => {
  const db = c.env.DB
  const user = c.get('user')
  const userId = c.req.param('id')

  try {
    const formData = await c.req.formData()

    // Sanitize all user inputs to prevent XSS attacks
    const firstName = sanitizeInput(formData.get('first_name')?.toString())
    const lastName = sanitizeInput(formData.get('last_name')?.toString())
    const email = formData.get('email')?.toString()?.trim().toLowerCase() || ''
    const phone = sanitizeInput(formData.get('phone')?.toString()) || null
    const roleInput = formData.get('role')?.toString() || ''
    const validRoles = (await new RbacService(db).getRoles()).map((r) => r.id)
    const role = validRoles.includes(roleInput) ? roleInput : (validRoles[0] ?? 'admin')
    const isActive = formData.get('is_active') === '1'
    // What the form showed when it was opened: an unchanged box must not undo a change made since.
    const wasActive = formData.get('was_active')
    const setsActive = wasActive === null || (wasActive === '1') !== isActive
    const emailVerified = formData.get('email_verified') === '1'

    // Optional password change
    const newPassword = formData.get('new_password')?.toString() || ''
    const confirmPassword = formData.get('confirm_password')?.toString() || ''

    // Extract profile fields
    const profileDisplayName = sanitizeInput(formData.get('profile_display_name')?.toString()) || null
    // Extract custom profile fields (merged into the profile document below)
    const profileConfig = getUserProfileConfig()
    let sanitizedCustom: Record<string, any> | null = null
    if (profileConfig) {
      const rawCustom = extractCustomFieldsFromForm(formData, profileConfig)
      const sanitized = sanitizeCustomData(rawCustom, profileConfig)
      const validation = validateCustomData(sanitized, profileConfig)
      if (!validation.valid) {
        const errorMessages = Object.values(validation.errors).join(', ')
        return c.html(renderAlert({ type: 'error', message: errorMessages, dismissible: true }), 400)
      }
      sanitizedCustom = sanitized
    }

    if (userId === user!.userId && !isActive) {
      return c.html(renderAlert({ type: 'error', message: 'You cannot deactivate your own account.', dismissible: true }))
    }

    // Validate required fields
    if (!email) {
      return c.html(renderAlert({
        type: 'error',
        message: 'Email is required.',
        dismissible: true
      }))
    }

    // Validate email format
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/
    if (!emailRegex.test(email)) {
      return c.html(renderAlert({
        type: 'error',
        message: 'Please enter a valid email address.',
        dismissible: true
      }))
    }

    // Validate password if provided
    if (newPassword) {
      if (newPassword.length < 8) {
        return c.html(renderAlert({
          type: 'error',
          message: 'Password must be at least 8 characters long.',
          dismissible: true
        }))
      }
      if (newPassword.length > MAX_PASSWORD_LENGTH) {
        return c.html(renderAlert({
          type: 'error',
          message: `Password must be at most ${MAX_PASSWORD_LENGTH} characters long.`,
          dismissible: true
        }))
      }
      if (newPassword !== confirmPassword) {
        return c.html(renderAlert({
          type: 'error',
          message: 'Passwords do not match.',
          dismissible: true
        }))
      }
    }

    // Check if email is taken by another user
    const checkStmt = db.prepare(`
      SELECT id FROM auth_user
      WHERE email = ? AND id != ?
    `)
    const existingUser = await checkStmt.bind(email, userId).first()

    if (existingUser) {
      return c.html(renderAlert({
        type: 'error',
        message: 'Email is already taken by another user.',
        dismissible: true
      }))
    }

    // Update user (removed bio - now in profile)
    await ensureAccessValidAfterColumn(db)
    const updateStmt = db.prepare(`
      UPDATE auth_user SET
        first_name = ?, last_name = ?, email = ?,
        phone = ?, role = ?, is_active = COALESCE(?, is_active), email_verified = ?,
        updated_at = ?,
        access_valid_after = CASE WHEN is_active = 0 AND ? = 1 THEN ? ELSE access_valid_after END,
        password_reset_token = CASE WHEN ? = 0 OR email <> ? THEN NULL ELSE password_reset_token END,
        invitation_token = CASE WHEN is_active = 1 OR ? = 1 THEN NULL WHEN email <> ? THEN ${WITHDRAWN_INVITATION} ELSE invitation_token END
      WHERE id = ?
    `)
    const newActive = setsActive ? (isActive ? 1 : 0) : null

    // The password goes with the status, so a reactivated account never has the old one.
    const passwordHash = newPassword ? await AuthManager.hashPassword(newPassword) : null
    const origin = new URL(c.req.url).origin
    const previousEmail = (await db.prepare('SELECT email FROM auth_user WHERE id = ?').bind(userId).first<{ email: string }>())?.email
    if (newActive === 1) await endUserAccess(c.env, userId, origin, c.get('extendBetterAuth'))
    const validAfter = newActive === 1 ? await nextAccessStart() : 0
    const update = updateStmt.bind(
      firstName, lastName, email,
      phone, role, newActive, emailVerified ? 1 : 0,
      Date.now(),
      newActive, validAfter,
      newActive, email, // a link sent to the old address stops working
      newActive, email, // only a pending invitee who stays inactive keeps their invitation
      userId
    )
    await db.batch([
      update,
      ...(newActive === null ? [] : [cancelPendingSignIns(db, userId, validAfter, previousEmail)]),
      ...(passwordHash === null ? [] : [
        db.prepare(`
          UPDATE auth_user SET password_hash = ?, password_reset_token = NULL, updated_at = ? WHERE id = ?
        `).bind(passwordHash, Date.now(), userId),
        ...syncCredentialPassword(db, userId, passwordHash),
      ]),
    ])
    if (newActive === 0) await endUserAccess(c.env, userId, origin, c.get('extendBetterAuth'), previousEmail)

    // Check if any profile field has data
    const hasProfileData = profileDisplayName

    if (hasProfileData || sanitizedCustom !== null) {
      // Persist to the user_profile document (typed fields + custom namespace).
      await writeProfileData(db, userId, {
        displayName: profileDisplayName,
        ...(sanitizedCustom !== null ? { custom: sanitizedCustom } : {}),
      }, user!.userId)
    }

    // Log the activity
    await logActivity(
      db, user!.userId, 'user.update', 'users', userId,
      { fields: ['first_name', 'last_name', 'email', 'phone', 'role', 'is_active', 'email_verified', 'profile', ...(newPassword ? ['password'] : [])] },
      c.req.header('x-forwarded-for') || c.req.header('cf-connecting-ip'),
      c.req.header('user-agent')
    )

    const stored = setsActive
      ? null
      : await db.prepare('SELECT is_active FROM auth_user WHERE id = ?').bind(userId).first<{ is_active: number }>()
    const nowActive = stored ? Boolean(stored.is_active) : isActive
    const message = nowActive === isActive
      ? 'User updated successfully!'
      : `User updated. Their account was ${nowActive ? 'activated' : 'deactivated'} after you opened this page, and that was kept.`
    return c.html(
      renderAlert({ type: 'success', message, dismissible: true, className: 'mb-4' }) +
        renderWasActive(nowActive, true) +
        renderActiveCheckbox(nowActive, true)
    )

  } catch (error) {
    console.error('User update error:', error)
    return c.html(renderAlert({
      type: 'error',
      message: 'Failed to update user. Please try again.',
      dismissible: true
    }))
  }
})

/**
 * POST /admin/users/:id/toggle - Toggle user active status
 */
userRoutes.post('/users/:id/toggle', async (c) => {
  const db = c.env.DB
  const user = c.get('user')
  const userId = c.req.param('id')

  try {
    const body = await c.req.json().catch(() => null)
    const active = body?.active
    if (typeof active !== 'boolean') {
      return c.json({ error: '"active" must be true or false' }, 400)
    }

    // Prevent self-deactivation
    if (userId === user!.userId && !active) {
      return c.json({ error: 'You cannot deactivate your own account' }, 400)
    }

    // Check if user exists
    const userStmt = db.prepare(`
      SELECT id, email FROM auth_user WHERE id = ?
    `)
    const userToToggle = await userStmt.bind(userId).first() as any

    if (!userToToggle) {
      return c.json({ error: 'User not found' }, 404)
    }

    // Toggle user status
    await ensureAccessValidAfterColumn(db)
    const toggleStmt = db.prepare(`
      UPDATE auth_user SET
        is_active = ?,
        access_valid_after = CASE WHEN is_active = 0 AND ? = 1 THEN ? ELSE access_valid_after END,
        password_reset_token = CASE WHEN ? = 0 THEN NULL ELSE password_reset_token END,
        invitation_token = CASE WHEN is_active = 1 OR ? = 1 THEN NULL ELSE ${WITHDRAWN_INVITATION} END, updated_at = ?
      WHERE id = ?
    `)
    const flag = active ? 1 : 0
    const origin = new URL(c.req.url).origin
    // Also before activating: codes left from when the account was inactive must not work once it isn't.
    if (active) await endUserAccess(c.env, userId, origin, c.get('extendBetterAuth'))
    const validAfter = active ? await nextAccessStart() : 0
    await db.batch([
      toggleStmt.bind(flag, flag, validAfter, flag, flag, Date.now(), userId),
      cancelPendingSignIns(db, userId, validAfter),
    ])
    if (!active) await endUserAccess(c.env, userId, origin, c.get('extendBetterAuth'))

    // Log the activity
    await logActivity(
      db, user!.userId, active ? 'user.activate' : 'user.deactivate', 'users', userId,
      { email: userToToggle.email },
      c.req.header('x-forwarded-for') || c.req.header('cf-connecting-ip'),
      c.req.header('user-agent')
    )

    return c.json({
      success: true,
      message: active ? 'User activated successfully' : 'User deactivated successfully'
    })

  } catch (error) {
    console.error('User toggle error:', error)
    return c.json({ error: 'Failed to toggle user status' }, 500)
  }
})

/**
 * DELETE /admin/users/:id - Delete user
 */
userRoutes.delete('/users/:id', async (c) => {
  const db = c.env.DB
  const user = c.get('user')
  const userId = c.req.param('id')

  try {
    // Get request body to check for hard delete option
    const body = await c.req.json().catch(() => ({ hardDelete: false }))
    const hardDelete = body.hardDelete === true

    // Prevent self-deletion
    if (userId === user!.userId) {
      return c.json({ error: 'You cannot delete your own account' }, 400)
    }

    // Check if user exists
    const userStmt = db.prepare(`
      SELECT id, email FROM auth_user WHERE id = ?
    `)
    const userToDelete = await userStmt.bind(userId).first() as any

    if (!userToDelete) {
      return c.json({ error: 'User not found' }, 404)
    }

    await ensureAccessValidAfterColumn(db)
    if (hardDelete) {
      // Hard delete - permanently remove from database
      // Switched off first, because an emailed link left over could create the account again. In one
      // batch, so that a delete the database refuses changes nothing.
      await db.batch([
        db.prepare('UPDATE auth_user SET is_active = 0 WHERE id = ?').bind(userId),
        cancelPendingSignIns(db, userId),
        db.prepare('DELETE FROM auth_user WHERE id = ?').bind(userId),
      ])
      await endUserAccess(c.env, userId, new URL(c.req.url).origin, c.get('extendBetterAuth'), userToDelete.email)

      // Log the activity
      await logActivity(
        db, user!.userId, 'user!.hard_delete', 'users', userId,
        { email: userToDelete.email, permanent: true },
        c.req.header('x-forwarded-for') || c.req.header('cf-connecting-ip'),
        c.req.header('user-agent')
      )

      return c.json({
        success: true,
        message: 'User permanently deleted'
      })
    } else {
      // Soft delete - deactivate by setting is_active = 0
      const deleteStmt = db.prepare(`
        UPDATE auth_user SET is_active = 0, password_reset_token = NULL, updated_at = ?,
          invitation_token = CASE WHEN is_active = 1 THEN NULL ELSE ${WITHDRAWN_INVITATION} END
        WHERE id = ?
      `)
      await db.batch([deleteStmt.bind(Date.now(), userId), cancelPendingSignIns(db, userId)])
      await endUserAccess(c.env, userId, new URL(c.req.url).origin, c.get('extendBetterAuth'))

      // Log the activity
      await logActivity(
        db, user!.userId, 'user!.soft_delete', 'users', userId,
        { email: userToDelete.email },
        c.req.header('x-forwarded-for') || c.req.header('cf-connecting-ip'),
        c.req.header('user-agent')
      )

      return c.json({
        success: true,
        message: 'User deactivated successfully'
      })
    }

  } catch (error) {
    console.error('User deletion error:', error)
    return c.json({ error: 'Failed to delete user' }, 500)
  }
})

/**
 * POST /admin/invite-user - Invite a new user
 */
userRoutes.post('/invite-user', async (c) => {
  const db = c.env.DB
  const user = c.get('user')

  try {
    const formData = await c.req.formData()

    // Sanitize all user inputs to prevent XSS attacks
    const email = formData.get('email')?.toString()?.trim().toLowerCase() || ''
    const role = formData.get('role')?.toString()?.trim() || 'viewer'
    const firstName = sanitizeInput(formData.get('first_name')?.toString())
    const lastName = sanitizeInput(formData.get('last_name')?.toString())

    // Validate input
    if (!email || !firstName || !lastName) {
      return c.json({ error: 'Email, first name, and last name are required' }, 400)
    }

    // Validate email format
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/
    if (!emailRegex.test(email)) {
      return c.json({ error: 'Please enter a valid email address' }, 400)
    }

    // Check if user already exists
    const existingUserStmt = db.prepare(`
      SELECT id FROM auth_user WHERE email = ?
    `)
    const existingUser = await existingUserStmt.bind(email).first()

    if (existingUser) {
      return c.json({ error: 'A user with this email already exists' }, 400)
    }

    // Generate invitation token
    const invitationToken = crypto.randomUUID()
    // const invitationExpires = Date.now() + (7 * 24 * 60 * 60 * 1000) // 7 days

    // Create user record with invitation
    const userId = crypto.randomUUID()
    const createUserStmt = db.prepare(`
      INSERT INTO auth_user (
        id, email, first_name, last_name, role, 
        invitation_token, invited_by, invited_at,
        is_active, email_verified, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `)

    await createUserStmt.bind(
      userId, email, firstName, lastName, role,
      invitationToken, user!.userId, Date.now(),
      0, 0, Date.now(), Date.now()
    ).run()

    // Log the activity
    await logActivity(
      db, user!.userId, 'user!.invite_sent', 'users', userId,
      { email, role, invited_user_id: userId },
      c.req.header('x-forwarded-for') || c.req.header('cf-connecting-ip'),
      c.req.header('user-agent')
    )

    // In a real implementation, you would send an email here
    // For now, we'll return the invitation link
    const invitationLink = `${c.req.header('origin') || 'http://localhost:8787'}/auth/accept-invitation?token=${invitationToken}`

    return c.json({
      success: true,
      message: 'User invitation sent successfully',
      user: {
        id: userId,
        email,
        first_name: firstName,
        last_name: lastName,
        role
      },
      invitation_link: invitationLink // In production, this would be sent via email
    })

  } catch (error) {
    console.error('User invitation error:', error)
    return c.json({ error: 'Failed to send user invitation' }, 500)
  }
})

/**
 * POST /admin/resend-invitation/:id - Resend invitation
 */
userRoutes.post('/resend-invitation/:id', async (c) => {
  const db = c.env.DB
  const user = c.get('user')
  const userId = c.req.param('id')

  try {
    // Check if user exists and is invited but not active
    await ensureAccessValidAfterColumn(db)
    const userStmt = db.prepare(`
      SELECT id, email, first_name, last_name, role, invitation_token
      FROM auth_user 
      WHERE id = ? AND is_active = 0 AND invitation_token IS NOT NULL
    `)
    const invitedUser = await userStmt.bind(userId).first() as any

    if (!invitedUser) {
      return c.json({ error: 'User not found or invitation not valid' }, 404)
    }

    // Generate new invitation token
    const newInvitationToken = crypto.randomUUID()

    // Update invitation token and date
    const updateStmt = db.prepare(`
      UPDATE auth_user SET 
        invitation_token = ?, 
        invited_at = ?, 
        updated_at = ?
      WHERE id = ? AND is_active = 0 AND invitation_token = ?
    `)

    const updated = await updateStmt.bind(
      newInvitationToken,
      Date.now(),
      Date.now(),
      userId,
      invitedUser.invitation_token
    ).run()
    // Removed, accepted or resent since it was read above.
    if (!updated.meta.changes) {
      return c.json({ error: 'User not found or invitation not valid' }, 404)
    }

    // Log the activity
    await logActivity(
      db, user!.userId, 'user!.invitation_resent', 'users', userId,
      { email: invitedUser.email },
      c.req.header('x-forwarded-for') || c.req.header('cf-connecting-ip'),
      c.req.header('user-agent')
    )

    // Generate new invitation link
    const invitationLink = `${c.req.header('origin') || 'http://localhost:8787'}/auth/accept-invitation?token=${newInvitationToken}`

    return c.json({
      success: true,
      message: 'Invitation resent successfully',
      invitation_link: invitationLink
    })

  } catch (error) {
    console.error('Resend invitation error:', error)
    return c.json({ error: 'Failed to resend invitation' }, 500)
  }
})

/**
 * DELETE /admin/cancel-invitation/:id - Cancel invitation
 */
userRoutes.delete('/cancel-invitation/:id', async (c) => {
  const db = c.env.DB
  const user = c.get('user')
  const userId = c.req.param('id')

  try {
    // Check if user exists and is invited but not active
    const userStmt = db.prepare(`
      SELECT id, email, invitation_token FROM auth_user 
      WHERE id = ? AND is_active = 0 AND invitation_token IS NOT NULL
    `)
    const invitedUser = await userStmt.bind(userId).first() as any

    if (!invitedUser) {
      return c.json({ error: 'User not found or invitation not valid' }, 404)
    }

    // Delete the user record (since they haven't activated yet)
    const deleteStmt = db.prepare(`DELETE FROM auth_user WHERE id = ? AND is_active = 0 AND invitation_token = ?`)
    await ensureAccessValidAfterColumn(db)
    const [, deleted] = await db.batch([
      cancelPendingSignIns(db, userId), // an emailed link left over could create the account again
      deleteStmt.bind(userId, invitedUser.invitation_token),
    ])
    // Accepted, resent or removed since it was read above.
    if (!deleted!.meta.changes) {
      return c.json({ error: 'User not found or invitation not valid' }, 404)
    }
    await endUserAccess(c.env, userId, new URL(c.req.url).origin, c.get('extendBetterAuth'), invitedUser.email)

    // Log the activity
    await logActivity(
      db, user!.userId, 'user!.invitation_cancelled', 'users', userId,
      { email: invitedUser.email },
      c.req.header('x-forwarded-for') || c.req.header('cf-connecting-ip'),
      c.req.header('user-agent')
    )

    return c.json({
      success: true,
      message: 'Invitation cancelled successfully'
    })

  } catch (error) {
    console.error('Cancel invitation error:', error)
    return c.json({ error: 'Failed to cancel invitation' }, 500)
  }
})

/**
 * GET /admin/activity-logs - View activity logs
 */
userRoutes.get('/activity-logs', async (c) => {
  // activity_logs is not yet available — will be implemented as a plugin
  const user = c.get('user')
  const page = parseInt(c.req.query('page') || '1')
  const limit = parseInt(c.req.query('limit') || '50')
  const filters = {
    action: c.req.query('action') || '',
    resource_type: c.req.query('resource_type') || '',
    date_from: c.req.query('date_from') || '',
    date_to: c.req.query('date_to') || '',
    user_id: c.req.query('user_id') || ''
  }
  const pageData: ActivityLogsPageData = {
    logs: [],
    pagination: { page, limit, total: 0, pages: 0 },
    filters,
    user: {
      name: user!.email.split('@')[0] || user!.email,
      email: user!.email,
      role: user!.role
    }
  }
  return c.html(renderActivityLogsPage(pageData))
})

/**
 * GET /admin/activity-logs/export - Export activity logs to CSV
 */
userRoutes.get('/activity-logs/export', async (c) => {
  // activity_logs is not yet available — will be implemented as a plugin
  const csvHeaders = ['Timestamp', 'User', 'Email', 'Action', 'Resource Type', 'Resource ID', 'IP Address', 'Details']
  const csvContent = csvHeaders.join(',')
  const filename = `activity-logs-${new Date().toISOString().split('T')[0]}.csv`
  return new Response(csvContent, {
    headers: {
      'Content-Type': 'text/csv',
      'Content-Disposition': `attachment; filename="${filename}"`
    }
  })
})

export { userRoutes }