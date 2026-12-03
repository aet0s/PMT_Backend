// server/src/rbac/routePermissions.js
// Permission registry keyed by "METHOD /path".
// This is NOT the authoritative route list — the live Express stack is.
// The audit script reads both and cross-checks bidirectionally.
//
// Notes on convention:
//   permission: the requirePermission() key the middleware enforces
//   publicReason: for routes that are intentionally unauthenticated or self-scoped
//   selfScoped: routes protected by requireAuth only — the handler enforces
//               ownership or per-object access internally (no workspace RBAC key).
//   scope: 'company' | 'project' — dimension of the permission check
//   testOnly: only registered when NODE_ENV === 'test'
//
// Rules:
//   - Every real Express route MUST appear here.
//   - Every entry here MUST match a real Express route (no orphans).
//   - A route must have exactly one of: permission | publicReason | selfScoped.

const ROUTE_PERMISSIONS = new Map([
  ['GET /api/auth/check-email',             { publicReason: 'Pre-login email lookup — unauthenticated',                           scope: 'company' }],
  ['POST /api/auth/register-company',       { publicReason: 'Company registration — unauthenticated by design',                    scope: 'company' }],
  ['POST /api/auth/register/send-otp',      { publicReason: 'Onboarding OTP send',                                                scope: 'company' }],
  ['POST /api/auth/register/verify-otp',    { publicReason: 'Onboarding OTP verify',                                              scope: 'company' }],
  ['POST /api/auth/verify-registration',    { publicReason: 'Registration OTP verification',                                      scope: 'company' }],
  ['POST /api/auth/register',               { publicReason: 'Direct user registration via invite token',                           scope: 'company' }],
  ['POST /api/auth/login',                  { publicReason: 'Credential login step 1',                                            scope: 'company' }],
  ['POST /api/auth/2fa/verify-login',       { publicReason: 'TOTP / recovery-code login step 2 (pre-session)',                    scope: 'company' }],
  ['POST /api/auth/refresh',                { publicReason: 'Rotating refresh-token cookie exchange',                             scope: 'company' }],
  ['POST /api/auth/forgot-password/send-otp', { publicReason: 'Password reset OTP send',                                          scope: 'company' }],
  ['POST /api/auth/forgot-password/verify-otp', { publicReason: 'Password reset OTP verify',                                      scope: 'company' }],
  ['POST /api/auth/forgot-password/verify-token', { publicReason: 'Password reset token verification',                            scope: 'company' }],
  ['POST /api/auth/forgot-password/reset',  { publicReason: 'Password reset submission',                                          scope: 'company' }],

  // ─── Session management (self-scoped — owns their own sessions) ───────────
  ['GET /api/auth/sessions',                { selfScoped: 'session.view_own — user reads their own sessions',                     scope: 'company' }],
  ['DELETE /api/auth/sessions/:id',         { selfScoped: 'session.revoke_own — revoke own session; admin rank check in handler',  scope: 'company' }],
  ['POST /api/auth/sessions/revoke-others', { selfScoped: 'session.revoke_own — revoke all other sessions for self',              scope: 'company' }],
  ['POST /api/auth/logout',                 { selfScoped: 'session.revoke_own — invalidate current session',                      scope: 'company' }],
  ['POST /api/auth/logout-all',             { selfScoped: 'session.revoke_own — invalidate all sessions for self',                scope: 'company' }],

  // ─── 2FA management (self-scoped) ─────────────────────────────────────────
  ['POST /api/auth/2fa/generate',           { selfScoped: 'User generates their own TOTP secret',                                  scope: 'company' }],
  ['POST /api/auth/2fa/setup',              { selfScoped: 'Alias for 2fa/generate',                                               scope: 'company' }],
  ['POST /api/auth/2fa/confirm',            { selfScoped: 'User confirms their own TOTP setup',                                   scope: 'company' }],
  ['POST /api/auth/2fa/verify',             { selfScoped: 'Alias for 2fa/confirm',                                                scope: 'company' }],
  ['POST /api/auth/2fa/disable',            { selfScoped: 'User disables their own TOTP',                                         scope: 'company' }],
  ['GET /api/auth/2fa/status',              { selfScoped: 'User reads their own 2FA status',                                      scope: 'company' }],

  // ─── Profile / password (self-scoped) ─────────────────────────────────────
  ['GET /api/auth/me',                      { selfScoped: 'Authenticated user reads their own profile',                            scope: 'company' }],
  ['GET /api/auth/activity',                { selfScoped: 'Authenticated user reads their own security and auth activity',         scope: 'company' }],
  ['PUT /api/auth/profile',                 { selfScoped: 'Authenticated user updates their own profile',                          scope: 'company' }],
  ['PUT /api/auth/password',                { selfScoped: 'Authenticated user changes their own password',                         scope: 'company' }],
  ['POST /api/auth/password',               { selfScoped: 'Alias: authenticated user changes their own password',                  scope: 'company' }],
  ['POST /api/auth/change-password',        { selfScoped: 'Alias: authenticated user changes their own password',                  scope: 'company' }],

  // ─── Workspaces ───────────────────────────────────────────────────────────
  ['GET /api/workspaces',                                             { permission: 'workspace.view',             scope: 'company' }],
  ['GET /api/workspaces/:id',                                         { permission: 'workspace.view',             scope: 'company' }],
  ['POST /api/workspaces',                                            { permission: 'workspace.create',           scope: 'company' }],
  ['PATCH /api/workspaces/:id',                                       { permission: 'workspace.edit',             scope: 'company', note: 'fine-grained: workspace.edit, workspace.archive' }],
  ['POST /api/workspaces/:id/icon',                                   { permission: 'workspace.edit',             scope: 'company' }],
  ['DELETE /api/workspaces/:id/icon',                                 { permission: 'workspace.edit',             scope: 'company' }],
  ['POST /api/workspaces/:id/auto-archive',                           { permission: 'task.archive',                scope: 'company', note: 'auto-archive completed cards' }],
  ['DELETE /api/workspaces/:id',                                      { permission: 'workspace.delete',           scope: 'company' }],
  // my-permissions is self-evaluation — no workspace RBAC key; auth only
  ['GET /api/workspaces/:id/my-permissions',                          { selfScoped: 'User reads their own effective permissions for a workspace', scope: 'company' }],
  ['GET /api/workspaces/:id/my-tasks',                                { selfScoped: 'User reads their own assigned/created tasks, or authorized lead inspects member tasks', scope: 'company' }],
  ['GET /api/workspaces/:id/roles',                                   { permission: 'role.view',                  scope: 'company' }],
  ['POST /api/workspaces/:id/roles',                                  { permission: 'role.create',                scope: 'company' }],
  ['GET /api/workspaces/:id/members',                                 { permission: 'member.view',                scope: 'company' }],
  ['POST /api/workspaces/:id/members',                                { permission: 'member.invite',              scope: 'company' }],
  ['POST /api/workspaces/:id/invitations',                            { permission: 'member.invite',              scope: 'company' }],
  ['GET /api/workspaces/:id/invitations',                             { permission: 'member.view',                scope: 'company' }],
  ['GET /api/workspaces/:id/activity',                                { permission: 'activity.view',              scope: 'company' }],
  ['GET /api/workspaces/:id/reports',                                 { permission: 'report.view_project',        scope: 'project', note: 'filtered internally by accessibleBoardIds' }],
  ['GET /api/workspaces/:id/reports/team',                            { permission: 'report.view_team',           scope: 'project', note: 'requires report.view_project and report.view_team; server-paginated' }],
  ['GET /api/workspaces/:id/reports/members/:userId',                 { permission: 'report.view_team',           scope: 'project', note: 'requires report.view_project and report.view_team; filtered internally by accessibleBoardIds' }],
  ['GET /api/workspaces/:id/archived',                                { permission: 'archive.view',               scope: 'company' }],
  ['PATCH /api/workspaces/:id/members/:userId/role',                  { permission: 'member.assign_role',         scope: 'company', note: 'accepts member.assign_role or role.assign' }],
  ['DELETE /api/workspaces/:id/members/:userId',                      { permission: 'member.remove',              scope: 'company' }],
  ['POST /api/workspaces/:workspaceId/members/:userId/reset-password',{ permission: 'member.reset_password',      scope: 'company' }],
  ['POST /api/workspaces/:workspaceId/members/:userId/reset-2fa',     { permission: 'member.reset_2fa',           scope: 'company' }],
  ['POST /api/workspaces/:id/members/:userId/deactivate',             { permission: 'member.deactivate',          scope: 'company' }],
  ['POST /api/workspaces/:id/members/:userId/reactivate',             { permission: 'member.deactivate',          scope: 'company' }],
  ['GET /api/workspaces/:id/security',                                { permission: 'company.manage_security',    scope: 'company' }],
  ['PATCH /api/workspaces/:id/security',                              { permission: 'company.manage_security',    scope: 'company' }],
  ['GET /api/workspaces/:id/company-members',                         { permission: 'member.view',                scope: 'company' }],
  ['PATCH /api/workspaces/:id/company-members/:userId/role',          { permission: 'member.assign_role',         scope: 'company' }],
  ['POST /api/workspaces/:id/company-members/:userId/workspaces',     { permission: 'member.invite',              scope: 'company' }],
  ['POST /api/workspaces/:id/company-members/:userId/boards',         { permission: 'member.invite',              scope: 'company' }],
  ['DELETE /api/workspaces/:id/company-members/:userId',              { permission: 'member.remove',              scope: 'company' }],
  ['PATCH /api/workspaces/:id/company-members/:userId/credentials',   { permission: 'member.assign_role',         scope: 'company' }],
  ['PATCH /api/workspaces/:id/company-members/:userId/tester',        { permission: null,                       scope: 'company', note: 'Owner only (enforced via isOwnerRole internally)' }],
  ['GET /api/workspaces/:id/issues',                                  { permission: 'task.view',                  scope: 'company' }],
  ['GET /api/workspaces/:id/audit-events',                            { permission: 'audit.view',                 scope: 'workspace' }],
  ['GET /api/workspaces/:id/audit-events/facets',                     { permission: 'audit.view',                 scope: 'workspace' }],
  ['GET /api/workspaces/:id/audit-events/export',                     { permission: 'audit.export',               scope: 'workspace' }],
  ['POST /api/workspaces/:id/audit-events/verify',                    { permission: 'audit.view',                 scope: 'workspace' }],
  ['GET /api/workspaces/:id/audit-events/:eventId',                   { permission: 'audit.view',                 scope: 'workspace' }],
  ['GET /api/workspaces/:id/audit',                                   { permission: 'audit.view',                 scope: 'workspace' }],
  ['GET /api/workspaces/:id/audit/export',                            { permission: 'audit.export',               scope: 'workspace' }],
  ['GET /api/workspaces/:id/search',                                  { permission: 'search.use',                 scope: 'company' }],
  ['GET /api/workspaces/:id/daily-tracker',                           { permission: 'daily_tracker.view',         scope: 'company' }],
  ['GET /api/workspaces/:id/daily-tracker/people',                    { permission: 'daily_tracker.view_people',  scope: 'company' }],
  ['GET /api/workspaces/:id/checkins/pending',                        { permission: 'checkin.create',             scope: 'company' }],
  ['GET /api/workspaces/:id/leave-days',                              { permission: 'leave.request',              scope: 'company' }],
  ['POST /api/workspaces/:id/leave-days',                             { permission: 'leave.request',              scope: 'company' }],
  ['PATCH /api/workspaces/:id/leave-days/:leaveId',                   { permission: 'leave.approve',              scope: 'company' }],
  ['DELETE /api/workspaces/:id/leave-days/:leaveId',                  { permission: 'leave.request',              scope: 'company', note: 'fine-grained: leave.request (own) or leave.approve' }],

  // ─── Roles ────────────────────────────────────────────────────────────────
  ['PATCH /api/roles/:id',   { permission: 'role.edit',   scope: 'company', note: 'enforced inline in handler' }],
  ['DELETE /api/roles/:id',  { permission: 'role.delete', scope: 'company', note: 'enforced inline in handler' }],
  ['POST /api/roles/:id/reset-default', { permission: 'role.edit', scope: 'company', note: 'reset role permissions to default' }],

  // ─── Boards (Projects) ────────────────────────────────────────────────────
  ['GET /api/boards',                        { permission: 'project.view',          scope: 'company' }],
  ['POST /api/boards',                       { permission: 'project.create',        scope: 'company' }],
  ['GET /api/boards/:id',                    { permission: 'project.view',          scope: 'project', note: 'enforced inline in handler' }],
  ['PATCH /api/boards/:id',                  { permission: 'project.edit_settings', scope: 'project', note: 'fine-grained: project.edit_settings, project.archive, archive.restore' }],
  ['DELETE /api/boards/:id',                 { permission: 'project.delete',        scope: 'project' }],
  ['GET /api/boards/:id/archived',           { permission: 'archive.view',          scope: 'project', note: 'requires archive.view or project.view' }],
  ['POST /api/boards/:id/archive',           { permission: 'project.archive',       scope: 'project' }],
  ['POST /api/boards/:id/restore',           { permission: 'archive.restore',       scope: 'project' }],
  ['GET /api/boards/:id/attachments',        { permission: 'attachment.view',       scope: 'project', note: 'requires attachment.view or project.view' }],
  // workspace-members listed for board: authenticated, returns members of the parent workspace
  ['GET /api/boards/:id/workspace-members',  { permission: 'member.view',           scope: 'project', note: 'returns parent workspace members; enforced inline' }],
  ['GET /api/boards/:id/mention-candidates', { permission: 'project.view',          scope: 'project' }],
  ['POST /api/boards/:id/members',           { permission: 'project.manage_members',scope: 'project' }],
  ['PATCH /api/boards/:id/members/:userId/role', { permission: 'project.assign_role', scope: 'project' }],
  ['DELETE /api/boards/:id/members/:userId', { permission: 'project.manage_members',scope: 'project' }],
  ['GET /api/boards/:id/labels',             { permission: 'label.view',            scope: 'project', note: 'requires label.view or project.view' }],
  ['POST /api/boards/:id/labels',            { permission: 'label.create',          scope: 'project' }],
  ['PATCH /api/boards/:id/labels/:labelId',   { permission: 'label.edit',            scope: 'project' }],
  ['DELETE /api/boards/:id/labels/:labelId',  { permission: 'label.delete',          scope: 'project' }],

  // ─── Lists ────────────────────────────────────────────────────────────────
  ['POST /api/lists',        { permission: 'list.create', scope: 'project' }],
  ['PATCH /api/lists/:id',   { permission: 'list.edit',   scope: 'project', note: 'fine-grained: list.edit or list.reorder' }],
  ['DELETE /api/lists/:id',  { permission: 'list.delete', scope: 'project' }],

  // ─── Cards (Tasks) ────────────────────────────────────────────────────────
  ['GET /api/cards/:id',     { permission: 'task.view',     scope: 'project' }],
  ['POST /api/cards',        { permission: 'task.create',   scope: 'project' }],
  ['PATCH /api/cards/:id',   { permission: 'task.edit',     scope: 'project', note: 'fine-grained: task.edit, task.move, task.archive, task.restore' }],
  ['DELETE /api/cards/:id',  { permission: 'task.delete',   scope: 'project' }],

  // ─── Card: Labels & Members ───────────────────────────────────────────────
  ['POST /api/cards/:id/labels',            { permission: 'task.edit',             scope: 'project' }],
  ['POST /api/cards/:id/members',           { permission: 'task.assign',           scope: 'project' }],
  ['POST /api/cards/:id/assigners',         { permission: 'task.edit',             scope: 'project' }],
  ['POST /api/cards/:id/copy',              { permission: 'task.duplicate',        scope: 'project' }],

  // ─── Card: Check-ins ───────────────────────────────────────────────────────
  ['GET /api/cards/:id/checkins',                   { permission: 'checkin.view',          scope: 'project' }],
  ['POST /api/cards/:id/checkins',                  { permission: 'checkin.create',        scope: 'project' }],
  ['PATCH /api/cards/:id/checkins/:checkinId',      { permission: 'checkin.create',        scope: 'project' }],
  ['POST /api/checkins/:id/review',                 { permission: 'checkin.review',        scope: 'project' }],
  ['POST /api/checkin-reviews/:id/answer',          { permission: 'checkin.create',        scope: 'project' }],

  // ─── Card: Attachments & Comments ────────────────────────────────────────
  ['GET /api/cards/:id/attachments',        { permission: 'attachment.view',       scope: 'project' }],
  ['POST /api/cards/:id/attachments',       { permission: 'attachment.upload',     scope: 'project' }],
  ['POST /api/cards/:id/attachments/file',  { permission: 'attachment.upload',     scope: 'project' }],
  ['POST /api/cards/:id/attachments/link',  { permission: 'attachment.upload',     scope: 'project' }],
  ['DELETE /api/cards/attachments/:id',     { permission: 'attachment.delete_own', scope: 'project', note: 'enforces attachment.delete_own or attachment.delete_any' }],
  ['GET /api/cards/:id/comments',           { permission: 'comment.view',          scope: 'project' }],
  ['GET /api/cards/:id/mention-candidates',  { permission: 'comment.view',          scope: 'project' }],
  ['POST /api/cards/:id/comments',          { permission: 'comment.create',        scope: 'project' }],
  ['PATCH /api/cards/comments/:id',         { permission: 'comment.edit_own',      scope: 'project' }],
  ['DELETE /api/cards/comments/:id',        { permission: 'comment.delete_own',    scope: 'project', note: 'enforces comment.delete_own or comment.delete_any' }],

  // ─── Checklists ───────────────────────────────────────────────────────────
  ['POST /api/cards/:id/checklists',        { permission: 'checklist.create',      scope: 'project' }],
  ['DELETE /api/cards/checklists/:id',      { permission: 'checklist.delete',      scope: 'project' }],
  ['POST /api/cards/checklist-items',       { permission: 'checklist.edit',        scope: 'project' }],
  ['PATCH /api/cards/checklist-items/:id',  { permission: 'checklist.edit',        scope: 'project' }],
  ['DELETE /api/cards/checklist-items/:id', { permission: 'checklist.edit',        scope: 'project' }],

  // ─── Archive ──────────────────────────────────────────────────────────────
  ['GET /api/archive',                      { permission: 'archive.view',          scope: 'company', note: 'scopes by workspace membership' }],
  ['GET /api/archived',                     { permission: 'archive.view',          scope: 'company', note: 'scopes by workspace membership' }],

  // ─── Attachments & Upload ──────────────────────────────────────────────────
  ['GET /api/attachments',                  { permission: 'attachment.view',       scope: 'project', note: 'returns accessible attachments' }],
  ['GET /api/attachments/:id',              { permission: 'attachment.view',       scope: 'project', note: 'requires attachment.view or file.view' }],
  ['DELETE /api/attachments/:id',           { permission: 'attachment.delete_own', scope: 'project', note: 'enforces attachment.delete_own, attachment.delete_any, or file.delete' }],
  ['POST /api/attachments',                 { permission: 'attachment.upload',     scope: 'project' }],
  ['POST /api/upload',                      { selfScoped: 'User standalone file upload',                               scope: 'company' }],

  // ─── Invitations ─────────────────────────────────────────────────────────
  ['GET /api/invitations/verify',           { publicReason: 'Public validation of a signed invite link',              scope: 'company' }],
  // GET and DELETE invitations use inline requireWorkspaceAdmin check — effectivley member.invite
  ['GET /api/invitations',                  { permission: 'member.invite', scope: 'company', note: 'enforced via requireWorkspaceAdmin inline' }],
  ['POST /api/invitations',                 { permission: 'member.invite', scope: 'company', note: 'enforced via requireWorkspaceAdmin inline' }],
  ['POST /api/invitations/:id/regenerate',  { permission: 'member.invite', scope: 'company', note: 'enforced via requireWorkspaceAdmin inline' }],
  ['POST /api/invitations/:id/resend',      { permission: 'member.invite', scope: 'company', note: 'enforced via requireWorkspaceAdmin inline' }],
  // POST accept: authenticated; handler validates token + tenant membership
  ['POST /api/invitations/accept',          { selfScoped: 'Accepts a valid signed invite token; no RBAC key needed', scope: 'company' }],
  ['DELETE /api/invitations/:id',           { permission: 'member.invite', scope: 'company', note: 'enforced via requireWorkspaceAdmin inline' }],

  // ─── Notifications ────────────────────────────────────────────────────────
  // All notification routes are self-scoped (user operates on their own notifications)
  ['GET /api/notifications',                { selfScoped: 'notification.view_own — user reads their own notifications',         scope: 'company' }],
  ['GET /api/notifications/summary',        { selfScoped: 'notification.view_own — user reads their own notification summary',  scope: 'company' }],
  ['GET /api/notifications/unread-count',   { selfScoped: 'notification.view_own — user reads their own unread count',          scope: 'company' }],
  ['GET /api/notifications/preferences',    { selfScoped: 'notification.manage_own — user reads their own preferences',         scope: 'company' }],
  ['PATCH /api/notifications/preferences',  { selfScoped: 'notification.manage_own — user updates their own preferences',       scope: 'company' }],
  ['GET /api/notifications/mutes',          { selfScoped: 'notification.view_own — user reads their own mute settings',         scope: 'company' }],
  ['POST /api/notifications/mute',          { selfScoped: 'notification.manage_own — user mutes board or card notifications',   scope: 'company' }],
  ['POST /api/notifications/unmute',        { selfScoped: 'notification.manage_own — user unmutes board or card notifications', scope: 'company' }],
  ['PATCH /api/notifications/:id/read',     { selfScoped: 'notification.manage_own — user marks their own notification read',    scope: 'company' }],
  ['PATCH /api/notifications/:id/unread',   { selfScoped: 'notification.manage_own — user marks their own notification unread',  scope: 'company' }],
  ['PATCH /api/notifications/read-all',     { selfScoped: 'notification.manage_own — user marks all their notifications read',   scope: 'company' }],
  ['PATCH /api/notifications/board/:id/read-all', { selfScoped: 'notification.manage_own — user marks board notifications read', scope: 'company' }],
  ['PATCH /api/notifications/card/:id/read-all',  { selfScoped: 'notification.manage_own — user marks card notifications read',  scope: 'company' }],
  ['DELETE /api/notifications/:id',         { selfScoped: 'notification.manage_own — user deletes their own notification',       scope: 'company' }],
  ['DELETE /api/notifications/clear/read',  { selfScoped: 'notification.manage_own — user clears all read notifications',        scope: 'company' }],

  // ─── Personal Notes (strictly owner-private) ───────────────────────────────
  ['GET /api/notes',                        { permission: 'notes.view_own',   scope: 'company' }],
  ['POST /api/notes',                       { permission: 'notes.manage_own', scope: 'company' }],
  ['POST /api/notes/batch-positions',       { permission: 'notes.manage_own', scope: 'company' }],
  ['PATCH /api/notes/:id',                  { permission: 'notes.manage_own', scope: 'company' }],
  ['POST /api/notes/:id/duplicate',         { permission: 'notes.manage_own', scope: 'company' }],
  ['DELETE /api/notes/:id',                 { permission: 'notes.manage_own', scope: 'company' }],
  ['POST /api/notes/:id/restore',           { permission: 'notes.manage_own', scope: 'company' }],
  ['DELETE /api/notes/:id/purge',           { permission: 'notes.manage_own', scope: 'company' }],

  // ─── Web Push Notifications ────────────────────────────────────────────────
  ['POST /api/push/subscriptions',          { selfScoped: 'notification.manage_own — user registers or updates push device subscription', scope: 'company' }],
  ['GET /api/push/subscriptions',           { selfScoped: 'notification.manage_own — user lists own push device subscriptions',          scope: 'company' }],
  ['DELETE /api/push/subscriptions/:id',     { selfScoped: 'notification.manage_own — user revokes specific push device subscription',    scope: 'company' }],
  ['DELETE /api/push/subscriptions/current', { selfScoped: 'notification.manage_own — user revokes current device subscription on logout',scope: 'company' }],
  ['POST /api/push/test',                   { selfScoped: 'notification.manage_own — user dispatches test notification to own devices',   scope: 'company' }],

  // ─── Permissions Catalog & Self-Evaluation ────────────────────────────────
  // GET /api/permissions: returns the catalog; any authenticated user should see it
  ['GET /api/permissions',                  { permission: 'role.view', scope: 'company' }],
  ['GET /api/permissions/me',               { selfScoped: 'User evaluates their own effective permissions for a workspace/project', scope: 'project' }],

  // ─── Files & Avatars ──────────────────────────────────────────────────────
  ['POST /api/files/avatar',  { selfScoped: 'User uploads their own avatar',                                                                           scope: 'company' }],
  ['POST /api/files/preview-token', { selfScoped: 'Generate temporary viewer token for attachment preview',                                            scope: 'project' }],
  ['GET /api/files/avatars/:filename', { selfScoped: 'Authenticated user fetches company avatar within tenant context', scope: 'company' }],
  ['GET /api/files/:tenantId/*', { selfScoped: 'file.view — tenant isolation + inline per-attachment authorization in handler',                        scope: 'project' }],

  // ─── System Health & Time ─────────────────────────────────────────────────
  ['GET /api/health', { publicReason: 'Public infrastructure health check', scope: 'company' }],
  ['GET /api/time',   { publicReason: 'Public server time and IST timezone synchronization', scope: 'company' }],

  // ─── Test / Dev Only Endpoints ────────────────────────────────────────────
  ['POST /api/dev/reset-rate-limit', { publicReason: 'Test environment rate limit reset helper', scope: 'company', testOnly: true }],
]);

/**
 * Returns the permission declaration for a given method + path, or null.
 */
function getRouteDeclaration(method, path) {
  return ROUTE_PERMISSIONS.get(`${method.toUpperCase()} ${path}`) || null;
}

/**
 * Returns a flat array of all declarations for doc generation.
 */
function getRouteManifest() {
  return Array.from(ROUTE_PERMISSIONS.entries()).map(([key, decl]) => {
    const [method, ...rest] = key.split(' ');
    return { method, path: rest.join(' '), ...decl };
  });
}

module.exports = { ROUTE_PERMISSIONS, getRouteDeclaration, getRouteManifest };
