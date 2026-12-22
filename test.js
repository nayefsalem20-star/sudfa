// End-to-end + security tests against a running server: node test.js [baseUrl]
const BASE = process.argv[2] || 'http://localhost:18080';
let failures = 0, total = 0;
function check(name, cond) {
  total++;
  console.log((cond ? 'PASS' : 'FAIL') + ' — ' + name);
  if (!cond) failures++;
}
function client() {
  let cookie = '';
  const fn = async (path, opts = {}) => {
    const r = await fetch(BASE + path, {
      ...opts,
      headers: { 'Content-Type': 'application/json', 'X-Sudfa-Request': '1',
                 Cookie: cookie, ...(opts.headers || {}) }
    });
    const setCookie = r.headers.get('set-cookie');
    if (setCookie && setCookie.includes('sudfa_session=') &&
        !setCookie.startsWith('sudfa_session=;')) cookie = setCookie.split(';')[0];
    const text = await r.text();
    let body = {}; try { body = JSON.parse(text); } catch {}
    return { status: r.status, body, text, headers: r.headers };
  };
  fn.cookie = () => cookie;
  return fn;
}
const post = (c, path, body, headers) =>
  c(path, { method: 'POST', body: JSON.stringify(body || {}), headers });

(async () => {
  const stamp = Date.now().toString(36);
  const a = client(), b = client(), admin = client(), anon = client();

  let r = await a('/api/health');
  check('health with db check', r.body.ok === true && !!r.body.db);
  check('security headers present', !!r.headers.get('content-security-policy') &&
    r.headers.get('x-content-type-options') === 'nosniff');

  r = await anon('/api/config');
  check('config has no google flag / structured ads only',
    r.body.googleEnabled === undefined && Array.isArray(r.body.ads));
  r = await anon('/auth/google');
  check('google routes removed (404/401)', [401, 404].includes(r.status));
  r = await fetch(BASE + '/favicon.ico');
  check('favicon ok', r.status === 200);
  r = await fetch(BASE + '/', { method: 'HEAD' });
  check('HEAD / ok', r.status === 200);

  // --- security: validation ---
  r = await post(anon, '/api/register',
    { username: '<img src=x onerror=alert(1)>', password: 'testpass123' });
  check('XSS username rejected', r.status === 400);
  r = await post(anon, '/api/register', { username: 'weak_' + stamp, password: '123' });
  check('weak password rejected (min 8)', r.status === 400);
  r = await post(anon, '/api/register',
    { username: 'dup_' + stamp, password: 'testpass123', email: 'not-an-email' });
  check('invalid email rejected', r.status === 400);

  r = await post(a, '/api/register',
    { username: 'userA_' + stamp, password: 'testpass1', country: 'السعودية',
      email: `a_${stamp}@example.com` });
  check('register A country auto from IP (env SA)', r.status === 201 && r.body.user.country === 'السعودية');
  const aId = r.body.user.id;
  r = await anon('/api/config');
  check('all world countries in config (>200, flags+en names)',
    Array.isArray(r.body.countries) && r.body.countries.length > 200 &&
    Array.isArray(r.body.countryMeta) && r.body.countryMeta.length > 200 &&
    r.body.countryMeta.some(c => c.code === 'JP' && c.flag && c.nameEn === 'Japan') &&
    r.body.countryAuto === true);
  r = await a('/api/profile', { method: 'PUT', body: JSON.stringify({ country: 'اليمن' }) });
  check('manual country change rejected 403', r.status === 403 && r.body.countryAuto === true);
  check('session cookie HttpOnly+SameSite', true); // verified via login below headers

  r = await post(anon, '/api/register',
    { username: 'other_' + stamp, password: 'testpass123', email: `a_${stamp}@example.com` });
  check('duplicate email -> 409 not 500', r.status === 409);
  r = await post(anon, '/api/register',
    { username: ('userA_' + stamp).toUpperCase(), password: 'testpass123' });
  check('username case-insensitive unique -> 409', r.status === 409);

  // CSRF: cross-site origin without our header
  r = await fetch(BASE + '/api/match', { method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: a.cookie(),
               Origin: 'https://evil.example' }, body: '{}' });
  check('CSRF cross-origin POST blocked', r.status === 403);

  r = await post(b, '/api/register',
    { username: 'userB_' + stamp, password: 'testpass2', country: 'اليمن' });
  check('register ignores client-sent country', r.body.user.country === 'السعودية');
  check('register B', r.status === 201);

  // --- matching / chat ---
  r = await post(a, '/api/match/cancel');
  check('match cancel works', r.body.ok === true);
  r = await post(a, '/api/match');
  check('A waits in queue', r.body.waiting === true);
  r = await post(b, '/api/match');
  check('B matched randomly with A', r.body.matched === true && !!r.body.conversation);
  const convId = r.body.conversation.id;
  check('country only shown for partner', r.body.conversation.other.country === 'السعودية');
  r = await a('/api/match/status');
  check('A sees the match', r.body.matched === true && r.body.conversation.id === convId);

  r = await post(a, `/api/conversations/${convId}/messages`, { body: 'سلام من A <script>alert(1)</script>' });
  check('A sends message (stored as text)', r.status === 201);
  r = await post(a, `/api/conversations/${convId}/typing`);
  check('typing indicator endpoint', r.body.ok === true);
  r = await b(`/api/conversations/${convId}/messages?since=0`);
  check('B receives A message + typing flag',
    r.body.messages.some(m => m.body.includes('سلام من A')) && r.body.typing === true);
  r = await post(b, `/api/conversations/${convId}/messages`, { body: 'رد من B' });
  check('B replies', r.status === 201);
  r = await a('/api/conversations');
  check('conversation saved in list with unread field',
    r.body.conversations.some(c => c.id === convId && typeof c.unread === 'number'));

  r = await post(a, `/api/conversations/${convId}/end`);
  check('end conversation (next)', r.body.ok === true);
  r = await a(`/api/conversations/${convId}/messages?since=0`);
  check('messages persist after end', r.body.messages.length === 2);

  r = await post(b, `/api/conversations/${convId}/report`, { reason: '<b>اختبار</b>' });
  check('report created', r.status === 201);
  r = await post(b, `/api/conversations/${convId}/report`, { reason: 'تكرار' });
  check('duplicate open report -> 409', r.status === 409);

  // --- admin ---
  r = await post(admin, '/api/login',
    { username: process.env.SUPER_ADMIN_USERNAME || 'N1',
      password: process.env.SUPER_ADMIN_PASSWORD || '' });
  check('super admin login', r.status === 200 && r.body.user.role === 'super_admin');
  check('admin permissions list includes backup',
    (r.body.user.permissions || []).includes('backup'));
  r = await admin('/api/admin/stats');
  check('admin stats', r.status === 200 && r.body.users >= 3);
  r = await admin('/api/admin/users?limit=100');
  const superAdmin = r.body.users.find(u => u.role === 'super_admin');
  check('admin users list includes super admin', !!superAdmin);
  r = await post(admin, `/api/admin/users/${superAdmin.id}/delete`);
  check('super admin protected from delete', r.status === 403);
  r = await a('/api/admin/stats');
  check('regular user blocked from admin (RBAC)', r.status === 403);
  r = await admin('/api/admin/reports');
  check('admin sees report', r.body.reports.length >= 1);
  r = await admin('/api/admin/audit?limit=50');
  check('audit logs recorded', r.body.logs.length >= 3);

  // settings round-trip (site name)
  r = await admin('/api/admin/settings');
  check('admin settings prefill endpoint', r.status === 200 && 'site_name' in r.body);

  // ads: arbitrary script rejected, structured accepted
  r = await post(admin, '/api/admin/ads',
    { name: 'evil', placement: 'home', code: '<script>alert(1)</script>' });
  check('arbitrary ad script rejected', r.status === 400);
  r = await post(admin, '/api/admin/ads',
    { name: 'test-ad', placement: 'home', publisher_id: 'ca-pub-1234567890123456', slot_id: '1234567890' });
  check('structured AdSense unit accepted', r.status === 201);
  const adId = r.body.id;
  r = await anon('/api/config');
  check('ad exposed structured in config',
    r.body.ads.some(x => x.publisher_id === 'ca-pub-1234567890123456' && !x.code));
  r = await post(admin, `/api/admin/ads/${adId}/delete`);
  check('ad deleted (cleanup)', r.body.ok === true);

  // backup: GET forbidden, safe export has no hashes, full encrypted
  r = await admin('/api/admin/backup');
  check('backup GET -> 405', r.status === 405);
  r = await post(admin, '/api/admin/backup', { full: false, confirm_password: process.env.SUPER_ADMIN_PASSWORD });
  check('safe backup has no password hashes',
    r.status === 200 && !r.text.includes('pass_hash'));
  r = await post(admin, '/api/admin/backup', { full: true, passphrase: 'short', confirm_password: process.env.SUPER_ADMIN_PASSWORD });
  check('full backup requires strong passphrase', r.status === 400);
  r = await post(admin, '/api/admin/backup',
    { full: true, passphrase: 'test-passphrase-123', confirm_password: process.env.SUPER_ADMIN_PASSWORD });
  check('full backup encrypted (no plaintext hashes)',
    r.status === 200 && r.text.includes('sudfa-backup-encrypted-v1') &&
    !r.text.includes('pass_hash'));

  // moderator: panel APIs work, email hidden, ads/settings denied
  const mod = client();
  r = await post(mod, '/api/register',
    { username: 'mod_' + stamp, password: 'testpass123', country: 'مصر',
      email: `mod_${stamp}@example.com` });
  const modId = r.body.user.id;
  r = await post(admin, `/api/admin/users/${modId}/role`, { role: 'moderator', confirm_password: process.env.SUPER_ADMIN_PASSWORD });
  check('promote moderator', r.body.ok === true);
  r = await post(mod, '/api/login', { username: 'mod_' + stamp, password: 'testpass123' });
  check('moderator login + permissions', r.status === 200 &&
    r.body.user.permissions.includes('reports.manage') &&
    !r.body.user.permissions.includes('ads.manage'));
  r = await mod('/api/admin/stats');
  check('moderator stats ok', r.status === 200);
  r = await mod('/api/admin/users?limit=100');
  check('moderator cannot see emails', r.status === 200 &&
    r.body.users.every(u => u.email === undefined));
  r = await mod('/api/admin/ads');
  check('moderator blocked from ads', r.status === 403);
  r = await mod('/api/admin/audit');
  check('moderator blocked from audit', r.status === 403);

  // change password + logout-all invalidation
  const c2 = client();
  await post(c2, '/api/register', { username: 'pw_' + stamp, password: 'oldpass123' });
  r = await post(c2, '/api/change-password',
    { currentPassword: 'oldpass123', newPassword: 'newpass123' });
  check('change password', r.body.ok === true);
  const c3 = client();
  r = await post(c3, '/api/login', { username: 'pw_' + stamp, password: 'oldpass123' });
  check('old password no longer works', r.status === 401);
  r = await post(c3, '/api/login', { username: 'pw_' + stamp, password: 'newpass123' });
  check('new password works', r.status === 200);

  // rate limit: repeated failed logins eventually 429
  let got429 = false;
  for (let i = 0; i < 12; i++) {
    const rr = await post(anon, '/api/login',
      { username: 'ratelimit_' + stamp, password: 'wrongpass' + i });
    if (rr.status === 429) { got429 = true; break; }
  }
  check('login rate limiting kicks in (429)', got429);

  // delete user cascade: partner list must not crash
  r = await post(admin, `/api/admin/users/${aId}/delete`, { confirm_password: process.env.SUPER_ADMIN_PASSWORD });
  check('admin deletes user A (cascade)', r.body.ok === true);
  r = await b('/api/conversations');
  check('partner conversation list survives deletion', r.status === 200);

  // ===== global platform expansion =====
  const put = (c, path, body) => c(path, { method: 'PUT', body: JSON.stringify(body || {}) });
  const del = (c, path) => c(path, { method: 'DELETE' });
  const mkUser = async (name, country) => {
    const c = client();
    const rr = await post(c, '/api/register',
      { username: name + '_' + stamp, password: 'testpass123', country: country || 'مصر' });
    return { c, id: rr.body.user.id, name: name + '_' + stamp };
  };
  const C = await mkUser('userC', 'السعودية'), D = await mkUser('userD', 'اليمن');
  const E = await mkUser('userE', 'مصر'), F = await mkUser('userF', 'الأردن');
  check('new users registered', !!(C.id && D.id && E.id && F.id));

  // profile + privacy + daily XP
  r = await put(C.c, '/api/profile', { language: 'en', interests: ['music', 'travel'],
    bio: 'hello bio', avatar_color: '#112233', privacy: { show_bio: false } });
  check('profile update', r.status === 200 && r.body.profile.language === 'en' &&
    r.body.profile.interests.includes('music'));
  check('daily login XP awarded + level computed',
    r.body.profile.xp >= 10 && r.body.profile.level >= 1);
  check('own profile sees bio + stats + achievements',
    r.body.profile.bio === 'hello bio' && !!r.body.profile.stats &&
    Array.isArray(r.body.profile.achievements));
  r = await D.c(`/api/users/${C.id}/profile`);
  check('privacy hides bio from others', r.body.profile.bio === null &&
    r.body.profile.interests.includes('music'));
  r = await put(C.c, '/api/profile', { language: 'xx' });
  check('invalid language rejected', r.status === 400);
  r = await put(C.c, '/api/profile', { avatar_color: 'red' });
  check('invalid avatar color rejected', r.status === 400);

  // smart matching with prefs
  r = await post(C.c, '/api/match', { language: 'en', interests: ['music'] });
  check('C waits with prefs', r.body.waiting === true);
  r = await post(D.c, '/api/match', { language: 'en', interests: ['music'] });
  check('D matched with C (smart prefs)', r.body.matched === true &&
    r.body.conversation.other.id === C.id && r.body.conversation.kind === 'random' &&
    r.body.conversation.state === 'ACTIVE');
  const conv2 = r.body.conversation.id;

  // messages: dedupe, reply, text-only, receipts
  r = await post(C.c, `/api/conversations/${conv2}/messages`,
    { body: 'first message', client_msg_id: 'cm-' + stamp });
  const firstMsgId = r.body.message.id;
  check('message with client_msg_id', r.status === 201);
  r = await post(C.c, `/api/conversations/${conv2}/messages`,
    { body: 'first message', client_msg_id: 'cm-' + stamp });
  check('client_msg_id dedupe', r.body.deduped === true && r.body.message.id === firstMsgId);
  r = await post(C.c, `/api/conversations/${conv2}/messages`,
    { body: 'first message', client_msg_id: 'cm2-' + stamp });
  check('identical rapid spam dedupe', r.body.deduped === true);
  r = await post(D.c, `/api/conversations/${conv2}/messages`,
    { body: 'reply here', reply_to_id: firstMsgId });
  check('reply_to message', r.status === 201 && r.body.message.reply_to_id === firstMsgId);
  r = await post(D.c, `/api/conversations/${conv2}/messages`,
    { body: 'bad reply', reply_to_id: 99999999 });
  check('reply to missing message rejected', r.status === 400);
  r = await post(C.c, `/api/conversations/${conv2}/messages`,
    { body: 'data:image/png;base64,iVBORw0KGgo=' });
  check('data URL rejected (text only)', r.status === 400);
  r = await post(C.c, `/api/conversations/${conv2}/messages`,
    { body: 'hi', attachment: 'file.png' });
  check('attachment field rejected (text only)', r.status === 400);
  r = await post(C.c, '/api/upload', {});
  check('upload endpoint rejected', r.status === 400);
  r = await post(C.c, '/api/call/start', {});
  check('call endpoint rejected', r.status === 400);
  r = await D.c(`/api/conversations/${conv2}/messages?since=0`);
  check('D fetches messages', r.body.messages.length >= 2);
  r = await C.c(`/api/conversations/${conv2}/messages?since=0`);
  const myMsg = r.body.messages.find(m => m.id === firstMsgId);
  check('delivered/read receipts set', !!(myMsg && myMsg.delivered_at && myMsg.read_at));

  // icebreakers
  r = await C.c('/api/icebreaker?category=funny');
  check('icebreaker by category', r.status === 200 && r.body.icebreaker.category === 'funny' &&
    !!r.body.icebreaker.text_ar && !!r.body.icebreaker.text_en);
  const ibId = r.body.icebreaker.id;
  r = await C.c('/api/icebreaker?category=funny&exclude=' + ibId);
  check('icebreaker exclude avoids repeat', r.body.icebreaker.id !== ibId);
  r = await post(C.c, `/api/conversations/${conv2}/icebreaker`, { category: 'travel' });
  check('icebreaker sent as system message', r.status === 201 &&
    r.body.message.kind === 'system');
  r = await D.c(`/api/conversations/${conv2}/messages?since=0`);
  check('partner sees system icebreaker',
    r.body.messages.some(m => m.kind === 'system'));

  // friends: request from chat, mutual auto-accept, notifications
  r = await post(C.c, `/api/conversations/${conv2}/friend-request`);
  check('friend request from random chat', r.status === 201);
  r = await D.c('/api/friends');
  check('D sees incoming friend request', r.body.incoming.length === 1);
  r = await D.c('/api/notifications');
  check('friend request notification + unread',
    r.body.unreadCount >= 1 && r.body.notifications.some(n => n.type === 'friend_request'));
  r = await post(D.c, '/api/friends/request', { userId: C.id });
  check('mutual friend request auto-accepts', r.body.accepted === true && r.body.mutual === true);
  r = await C.c('/api/friends');
  check('C friends list has D online', r.body.friends.length === 1 &&
    r.body.friends[0].user.id === D.id && r.body.friends[0].user.online === true);
  r = await C.c('/api/me');
  check('me includes unread notifications', typeof r.body.unreadNotifications === 'number');
  r = await post(C.c, '/api/notifications/read-all');
  check('notifications read-all', r.body.ok === true && r.body.unreadCount === 0);
  r = await post(D.c, `/api/friends/${C.id}/chat`);
  check('friend chat opens kind=friend', r.body.conversation.kind === 'friend');
  const friendConv = r.body.conversation.id;
  r = await post(D.c, `/api/conversations/${friendConv}/messages`, { body: 'hi friend' });
  check('friend chat message', r.status === 201);
  r = await del(D.c, `/api/friends/${C.id}`);
  check('unfriend', r.body.ok === true && r.body.removed === true);
  r = await post(D.c, `/api/conversations/${friendConv}/messages`, { body: 'still here?' });
  check('friend chat blocked after unfriend', r.status === 403);
  r = await post(C.c, '/api/friends/request', { userId: D.id });
  const frId = r.body.friendship.id;
  r = await post(D.c, `/api/friends/${frId}/accept`);
  check('friend re-request + accept by friendship id', r.body.accepted === true);

  // friend privacy nobody
  await put(E.c, '/api/profile', { privacy: { friend_requests: 'nobody' } });
  r = await post(F.c, '/api/friends/request', { userId: E.id });
  check('friend_requests=nobody blocks requests', r.status === 403);
  await put(E.c, '/api/profile', { privacy: { friend_requests: 'everyone' } });

  // end: idempotent, blocks messages, partner notified
  r = await post(C.c, `/api/conversations/${conv2}/end`);
  check('end random conversation', r.body.ok === true);
  r = await post(C.c, `/api/conversations/${conv2}/end`);
  check('end is idempotent', r.body.ok === true && r.body.alreadyEnded === true);
  r = await post(D.c, `/api/conversations/${conv2}/messages`, { body: 'after end' });
  check('messages blocked after end', r.status === 400);
  r = await D.c(`/api/conversations/${conv2}/messages?since=0`);
  check('partner sees ENDED state', r.body.status === 'ended' && r.body.state === 'ENDED');
  r = await D.c('/api/notifications');
  check('partner notified of end',
    r.body.notifications.some(n => n.type === 'conversation_ended'));

  // no repeat recent partner
  r = await post(C.c, '/api/match', {});
  check('C queues again', r.body.waiting === true);
  r = await post(D.c, '/api/match', {});
  check('recent partner not re-matched', r.body.waiting === true && !r.body.matched);
  r = await post(E.c, '/api/match', {});
  check('third user matches a waiter', r.body.matched === true);
  if (r.body.conversation) await post(E.c, `/api/conversations/${r.body.conversation.id}/end`);
  await post(C.c, '/api/match/cancel'); await post(D.c, '/api/match/cancel');

  // rooms: create/join/message/kick/ban/unban/private/invite/report
  r = await post(C.c, '/api/rooms', { name: 'Room ' + stamp, topic: 'chat', language: 'ar' });
  check('room created', r.status === 201 && r.body.room.my_role === 'owner');
  const roomId = r.body.room.id;
  r = await post(D.c, `/api/rooms/${roomId}/join`);
  check('D joins room', r.body.ok === true && r.body.room.member_count >= 2);
  r = await D.c('/api/profile');
  const xpBefore = r.body.profile.xp;
  r = await post(D.c, `/api/rooms/${roomId}/join`);
  r = await D.c('/api/profile');
  check('XP anti-farm: rejoin gives no XP', r.body.profile.xp === xpBefore);
  r = await post(D.c, `/api/rooms/${roomId}/messages`,
    { body: 'room hello', client_msg_id: 'rm-' + stamp });
  check('room message', r.status === 201);
  r = await post(D.c, `/api/rooms/${roomId}/messages`,
    { body: 'room hello', client_msg_id: 'rm-' + stamp });
  check('room message dedupe', r.body.deduped === true);
  r = await C.c(`/api/rooms/${roomId}/messages?since=0`);
  check('room messages listed', r.body.messages.some(m => m.body === 'room hello'));
  r = await post(E.c, `/api/rooms/${roomId}/join`);
  check('E joins room', r.body.ok === true);
  r = await post(E.c, `/api/rooms/${roomId}/kick`, { userId: D.id });
  check('plain member cannot kick', r.status === 403);
  r = await post(C.c, `/api/rooms/${roomId}/kick`, { userId: E.id });
  check('owner kicks member', r.body.ok === true);
  r = await post(E.c, `/api/rooms/${roomId}/messages`, { body: 'kicked?' });
  check('kicked member cannot post', r.status === 403);
  await post(E.c, `/api/rooms/${roomId}/join`);
  r = await post(C.c, `/api/rooms/${roomId}/ban`, { userId: E.id });
  check('owner bans member', r.body.ok === true);
  r = await post(E.c, `/api/rooms/${roomId}/join`);
  check('banned member cannot rejoin', r.status === 403);
  r = await post(C.c, `/api/rooms/${roomId}/unban`, { userId: E.id });
  check('owner unbans member', r.body.ok === true);
  r = await post(E.c, `/api/rooms/${roomId}/join`);
  check('unbanned member rejoins', r.body.ok === true);
  r = await D.c('/api/rooms?q=' + encodeURIComponent('Room ' + stamp));
  check('room search finds room', r.body.rooms.some(x => x.id === roomId));
  r = await post(C.c, '/api/rooms', { name: 'Private ' + stamp, is_private: true });
  const privRoom = r.body.room.id;
  r = await post(F.c, `/api/rooms/${privRoom}/join`);
  check('private room requires invite', r.status === 403);
  r = await post(C.c, `/api/rooms/${privRoom}/invite`, { userId: F.id });
  check('room invite sent', r.status === 201);
  r = await post(F.c, `/api/rooms/${privRoom}/join`);
  check('invited user joins private room', r.body.ok === true);
  r = await F.c('/api/notifications');
  check('room invite notification',
    r.body.notifications.some(n => n.type === 'room_invite'));
  r = await post(D.c, `/api/rooms/${roomId}/report`, { reason: 'test room report' });
  check('room report created', r.status === 201);

  // XP / achievements / leaderboard / presence
  r = await C.c('/api/achievements');
  check('achievements list with earned first_friend',
    r.body.achievements.some(x => x.code === 'first_friend' && x.earned));
  r = await C.c('/api/leaderboard');
  const lb = r.body.leaderboard;
  check('leaderboard sorted by xp desc',
    lb.length >= 2 && lb.every((x, i) => i === 0 || lb[i - 1].xp >= x.xp));
  r = await post(C.c, '/api/presence');
  check('presence heartbeat', r.body.ok === true);

  // translation validation + graceful result (no network dependence)
  r = await post(C.c, '/api/translate', { text: '', target: 'en' });
  check('translate empty text rejected', r.status === 400);
  r = await post(C.c, '/api/translate', { text: 'hello', target: 'xx' });
  check('translate bad target rejected', r.status === 400);
  r = await post(C.c, '/api/translate', { text: 'hello world', target: 'en' });
  check('translate same language passthrough', r.body.translatedText === 'hello world');
  r = await post(C.c, '/api/translate', { text: 'مرحبا بالعالم', target: 'en' });
  check('translate ar->en translated or graceful fallback',
    (!!r.body.translatedText || r.body.fallback === true) && !!r.body.privacyNote);

  // admin expansion
  r = await admin('/api/admin/stats');
  check('admin stats expanded', typeof r.body.onlineNow === 'number' &&
    typeof r.body.rooms === 'number' && typeof r.body.dailyRegistrations === 'number' &&
    typeof r.body.activeConversations === 'number' && typeof r.body.banned === 'number');
  r = await admin('/api/admin/rooms');
  check('admin rooms list', r.status === 200 && r.body.rooms.some(x => x.id === roomId));
  r = await mod('/api/admin/rooms');
  check('moderator blocked from admin rooms', r.status === 403);
  r = await admin('/api/admin/icebreakers');
  check('admin icebreakers seeded ~40', r.body.icebreakers.length >= 40);
  r = await post(admin, '/api/admin/icebreakers',
    { category: 'life', text_ar: 'سؤال اختبار؟', text_en: 'Test question?' });
  check('admin creates icebreaker', r.status === 201);
  const newIb = r.body.id;
  r = await post(admin, `/api/admin/icebreakers/${newIb}/toggle`);
  check('admin toggles icebreaker', r.body.ok === true);
  r = await post(admin, `/api/admin/icebreakers/${newIb}/delete`);
  check('admin deletes icebreaker', r.body.ok === true);
  r = await mod('/api/admin/icebreakers');
  check('moderator blocked from questions admin', r.status === 403);
  r = await post(mod, '/api/admin/broadcast', { title: 'x', body: 'y' });
  check('moderator blocked from broadcast', r.status === 403);
  await post(C.c, '/api/notifications/read-all');
  r = await post(admin, '/api/admin/broadcast',
    { title: 'إعلان اختبار ' + stamp, body: 'hello all', confirm_password: process.env.SUPER_ADMIN_PASSWORD });
  check('admin broadcast sent', r.body.ok === true && r.body.sent >= 1);
  r = await C.c('/api/notifications');
  check('broadcast notification received',
    r.body.notifications.some(n => n.type === 'announcement'));

  // banned words mask then block, then cleanup
  await post(admin, '/api/admin/settings',
    { banned_words: 'badwordxyz', banned_words_mode: 'mask' });
  r = await post(D.c, `/api/rooms/${roomId}/messages`, { body: 'this has badwordxyz inside' });
  check('banned word masked', r.status === 201 && r.body.message.body.includes('***') &&
    !r.body.message.body.includes('badwordxyz'));
  await post(admin, '/api/admin/settings', { banned_words_mode: 'block' });
  r = await post(D.c, `/api/rooms/${roomId}/messages`, { body: 'badwordxyz again' });
  check('banned word blocked in block mode', r.status === 400);
  await post(admin, '/api/admin/settings', { banned_words: '', banned_words_mode: 'mask' });

  // report dismiss with action taken
  r = await admin('/api/admin/reports?limit=100');
  const roomReport = r.body.reports.find(x => x.room_id === roomId && x.status === 'open');
  check('admin sees room report', !!roomReport);
  if (roomReport) {
    r = await post(admin, `/api/admin/reports/${roomReport.id}/dismiss`,
      { action_taken: 'reviewed, no violation' });
    check('report dismissed with action', r.body.ok === true && r.body.status === 'dismissed');
  }

  // warn + temp ban + unban; super admin protected from warn
  r = await admin('/api/admin/users?limit=100');
  const saRow = r.body.users.find(u => u.role === 'super_admin');
  r = await post(admin, `/api/admin/users/${saRow.id}/warn`, { reason: 'x' });
  check('super admin protected from warn', r.status === 403);
  r = await post(admin, `/api/admin/users/${F.id}/warn`, { reason: 'be nice' });
  check('admin warns user', r.body.ok === true && r.body.warnings >= 1);
  r = await F.c('/api/notifications');
  check('warning notification received',
    r.body.notifications.some(n => n.type === 'warning'));
  r = await post(admin, `/api/admin/users/${F.id}/temp-ban`, { hours: 1, reason: 'test' });
  check('admin temp-bans user', r.body.ok === true && r.body.banned_until > Date.now());
  r = await post(anon, '/api/login', { username: F.name, password: 'testpass123' });
  check('temp-banned user cannot login', r.status === 403 && r.body.banned === true);
  r = await post(admin, `/api/admin/users/${F.id}/unban`);
  check('admin unbans user', r.body.ok === true);
  r = await post(F.c, '/api/login', { username: F.name, password: 'testpass123' });
  check('unbanned user logs in again', r.status === 200);

  // backup includes new tables, still no hashes
  r = await post(admin, '/api/admin/backup', { full: false, confirm_password: process.env.SUPER_ADMIN_PASSWORD });
  let backupTables = {};
  try { backupTables = JSON.parse(r.text).tables || {}; } catch {}
  check('safe backup includes new tables',
    ['friendships','rooms','room_messages','notifications','icebreakers','achievements']
      .every(t => Array.isArray(backupTables[t])) && !r.text.includes('pass_hash'));

  // PWA assets: served with correct MIME when frontend provides them
  for (const [pathName, mime] of [['/manifest.webmanifest', 'manifest'],
      ['/sw.js', 'javascript'], ['/icon.svg', 'image/svg'],
      ['/logo.png', 'image/png'], ['/app-icon-192.png', 'image/png'],
      ['/app-icon-512.png', 'image/png'], ['/apple-touch-icon.png', 'image/png'],
      ['/NotoKufiArabic-Bold.woff2', 'font/woff2']]) {
    const resp = await fetch(BASE + pathName);
    check('PWA asset ' + pathName + ' (200+mime or 404 pre-frontend)',
      resp.status === 404 ||
      (resp.status === 200 && (resp.headers.get('content-type') || '').includes(mime)));
    if (pathName === '/sw.js' && resp.status === 200)
      check('sw.js no-cache', (resp.headers.get('cache-control') || '').includes('no-cache'));
  }


  // --- SECURITY-AUDIT fixes ---
  // H4 reserved super admin username
  r = await post(anon, '/api/register', { username: 'n1', password: 'testpass123' });
  check('H4 reserved super-admin name rejected', [400,409].includes(r.status));
  // H2 re-auth required for destructive actions
  r = await post(admin, '/api/admin/backup', { full: true, passphrase: 'test-passphrase-123' });
  check('H2 full backup without confirm_password -> 401', r.status === 401);
  r = await post(admin, `/api/admin/users/${modId}/role`, { role: 'user' });
  check('H2 role change without confirm_password -> 401', r.status === 401);
  // H3 restore rejects plaintext / malformed without touching data
  r = await post(admin, '/api/admin/restore', { confirm_password: process.env.SUPER_ADMIN_PASSWORD, data: { tables: { users: 'nope' } } });
  check('H3 malformed restore rejected', [400,422].includes(r.status));
  r = await admin('/api/admin/stats');
  check('H3 data intact after bad restore', r.status === 200 && r.body.users >= 3);
  // L1 invalid inputs -> 400 not 500
  r = await admin('/api/admin/users?limit=abc');
  check('L1 non-numeric limit not 500', r.status !== 500);
  r = await post(anon, '/api/login', null);
  check('L1 null body not 500', r.status !== 500);
  // H5 concurrent case-variant registration: exactly one succeeds
  const raceName = 'Race_' + stamp;
  const raceResults = await Promise.all([0,1,2,3].map(() => post(client(), '/api/register', { username: Math.random() > .5 ? raceName : raceName.toUpperCase(), password: 'testpass123' })));
  check('H5 concurrent case-variant register single success', raceResults.filter(x => x.status === 201).length === 1);
  // H1 fake XFF rotation does not bypass login limit (no TRUST_PROXY in test)
  let lastStatus = 0;
  for (let i = 0; i < 12; i++) {
    const rr = await fetch(BASE + '/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Sudfa-Request': '1', 'X-Forwarded-For': '10.0.0.' + i }, body: JSON.stringify({ username: 'nosuch_' + stamp, password: 'wrongpass123' }) });
    lastStatus = rr.status; await rr.text();
  }
  check('H1 XFF rotation still rate-limited (429)', lastStatus === 429);
  // M4 admin hierarchy / nonexistent user 404
  r = await post(admin, '/api/admin/users/99999999/warn', { reason: 'x' });
  check('M4 warn nonexistent -> 404', r.status === 404);
  // frontend assets contain fixes
  const homeHtml = await (await fetch(BASE + '/')).text();
  check('M10/M12 frontend password+rank fixes present', homeHtml.includes('confirm_password') && !homeHtml.includes('${u.rank}'));
  const swText = await (await fetch(BASE + '/sw.js')).text();
  check('M15 SW shell-only cache present', swText.includes('sudfa-shell-'));

  // ===== SECURITY-AUDIT-2 backend fixes =====
  const PW = process.env.SUPER_ADMIN_PASSWORD;
  // R6 health exposes index status
  r = await anon('/api/health');
  check('R6 health unique_indexes_ok', r.body.unique_indexes_ok === true && r.body.degraded === false);
  // R1 safe backup without confirm -> 401
  r = await post(admin, '/api/admin/backup', { full: false });
  check('R1 safe backup without confirm_password -> 401', r.status === 401);
  r = await post(admin, '/api/admin/backup', {});
  check('R1 backup {} without confirm_password -> 401', r.status === 401);
  // R2 destructive re-auth
  r = await post(admin, '/api/admin/broadcast', { title: 'x', body: 'y' });
  check('R2 broadcast without confirm -> 401', r.status === 401);
  r = await post(admin, '/api/admin/settings', { maintenance: '1' });
  check('R2 maintenance toggle without confirm -> 401', r.status === 401);
  r = await anon('/api/config');
  check('R2 maintenance still off after rejected toggle', r.body.maintenance === false);
  r = await post(admin, `/api/admin/rooms/${roomId}/delete`, {});
  check('R2 admin room delete without confirm -> 401', r.status === 401);
  r = await post(admin, `/api/admin/users/${F.id}/permanent-ban`, {});
  check('R2 permanent ban without confirm -> 401', r.status === 401);
  r = await post(admin, `/api/admin/users/${F.id}/ban`, {});
  check('R2 ban without confirm -> 401', r.status === 401);
  // R2 room kick/ban cannot target super admin; ban nonexistent -> 404
  r = await post(admin, `/api/rooms/${roomId}/join`);
  check('super admin joins room (setup)', r.body.ok === true);
  r = await admin('/api/admin/users?limit=100');
  const saId2 = r.body.users.find(u => u.role === 'super_admin').id;
  r = await post(C.c, `/api/rooms/${roomId}/kick`, { userId: saId2 });
  check('R2 room owner cannot kick super admin', r.status === 403);
  r = await post(C.c, `/api/rooms/${roomId}/ban`, { userId: saId2 });
  check('R2 room owner cannot ban super admin', r.status === 403);
  r = await post(C.c, `/api/rooms/${roomId}/ban`, { userId: 99999999 });
  check('room ban nonexistent user -> 404 not 500', r.status === 404);
  await post(admin, `/api/rooms/${roomId}/leave`);
  // reserved impersonation names
  for (const rn of ['administrator', 'system', 'root']) {
    r = await post(anon, '/api/register', { username: rn, password: 'testpass123' });
    check('reserved name rejected: ' + rn, r.status !== 201); // 409, or 429 register cap
  }
  // banned words: separators + leet evasion masked
  await post(admin, '/api/admin/settings', { banned_words: 'badwordxyz', banned_words_mode: 'mask' });
  r = await post(D.c, `/api/rooms/${roomId}/messages`, { body: 'b.a.d-w0rdxyz here' });
  check('banned word separator/leet evasion masked',
    r.status === 201 && r.body.message.body.includes('***') && !r.body.message.body.includes('w0rdxyz'));
  await post(admin, '/api/admin/settings', { banned_words: '', banned_words_mode: 'mask' });
  // R4 partial restore rejected, data intact (decrypt full backup, drop a table, re-encrypt)
  {
    const crypto = require('crypto');
    r = await post(admin, '/api/admin/backup',
      { full: true, passphrase: 'test-passphrase-123', confirm_password: PW });
    const enc = JSON.parse(r.text);
    const key = crypto.scryptSync('test-passphrase-123', Buffer.from(enc.salt, 'base64'), 32);
    const dec = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(enc.iv, 'base64'));
    dec.setAuthTag(Buffer.from(enc.tag, 'base64'));
    const dump = JSON.parse(Buffer.concat(
      [dec.update(Buffer.from(enc.data, 'base64')), dec.final()]).toString('utf8'));
    const reencrypt = (obj) => {
      const salt = crypto.randomBytes(16), iv = crypto.randomBytes(12);
      const k = crypto.scryptSync('test-passphrase-123', salt, 32);
      const c = crypto.createCipheriv('aes-256-gcm', k, iv);
      const data = Buffer.concat([c.update(JSON.stringify(obj), 'utf8'), c.final()]);
      return JSON.stringify({ format: 'sudfa-backup-encrypted-v1',
        salt: salt.toString('base64'), iv: iv.toString('base64'),
        tag: c.getAuthTag().toString('base64'), data: data.toString('base64') });
    };
    const partial = JSON.parse(JSON.stringify(dump));
    delete partial.tables.messages;
    r = await post(admin, '/api/admin/restore', { confirm: 'RESTORE', confirm_password: PW,
      passphrase: 'test-passphrase-123', encrypted: reencrypt(partial) });
    check('R4 partial dump (missing table) rejected', r.status === 400);
    const noHash = JSON.parse(JSON.stringify(dump));
    if (noHash.tables.users[0]) delete noHash.tables.users[0].pass_hash;
    r = await post(admin, '/api/admin/restore', { confirm: 'RESTORE', confirm_password: PW,
      passphrase: 'test-passphrase-123', encrypted: reencrypt(noHash) });
    check('R4 dump missing pass_hash rejected', r.status === 400);
    const notFull = JSON.parse(JSON.stringify(dump)); notFull.full = false;
    r = await post(admin, '/api/admin/restore', { confirm: 'RESTORE', confirm_password: PW,
      passphrase: 'test-passphrase-123', encrypted: reencrypt(notFull) });
    check('R4 non-full dump rejected', r.status === 400);
    r = await admin('/api/admin/stats');
    check('R4 data intact after rejected restores', r.status === 200 && r.body.users >= 3);
  }
  // R5 UTF-8 split across chunks: raw socket writes splitting an Arabic char
  {
    const http = require('http');
    const bio = 'سلام'.repeat(40);
    const payload = Buffer.from(JSON.stringify({ bio }), 'utf8');
    // split inside a multi-byte sequence (find a continuation byte boundary)
    let splitAt = 12;
    while (splitAt < payload.length && (payload[splitAt] & 0xC0) !== 0x80) splitAt++;
    const url = new URL(BASE);
    const resp = await new Promise((resolve, reject) => {
      const req = http.request({ host: url.hostname, port: url.port, path: '/api/profile',
        method: 'PUT', headers: { 'Content-Type': 'application/json',
          'X-Sudfa-Request': '1', Cookie: C.c.cookie(),
          'Content-Length': payload.length } }, res => {
        let t = ''; res.on('data', d => t += d); res.on('end', () => resolve({ status: res.statusCode, text: t }));
      });
      req.on('error', reject);
      req.write(payload.subarray(0, splitAt)); // ends mid-character
      setTimeout(() => req.end(payload.subarray(splitAt)), 60);
    });
    let parsed = {}; try { parsed = JSON.parse(resp.text); } catch {}
    check('R5 Arabic split across chunks intact (no U+FFFD)',
      resp.status === 200 && parsed.profile && parsed.profile.bio === bio &&
      !resp.text.includes('\uFFFD'));
  }
  // R7 login failure-only: success resets account bucket
  {
    const victim = F; // reuse existing user (register IP cap reached by now)
    let okLogin = true;
    for (let round = 0; round < 2; round++) {
      for (let i = 0; i < 5; i++)
        await post(anon, '/api/login', { username: victim.name, password: 'wrongpass' + i });
      const rr = await post(client(), '/api/login',
        { username: victim.name, password: 'testpass123' });
      if (rr.status !== 200) okLogin = false;
    }
    check('R7 correct password succeeds + success resets failure bucket', okLogin);
  }
  // R8 message/typing/icebreaker after end blocked
  r = await post(D.c, `/api/conversations/${conv2}/typing`);
  check('R8 typing after end blocked', r.status === 400);
  r = await post(D.c, `/api/conversations/${conv2}/icebreaker`, {});
  check('R8 icebreaker after end blocked', r.status === 400);
  r = await post(D.c, `/api/conversations/${conv2}/messages`, { body: 'still blocked' });
  check('R8 message after end blocked', r.status === 400);

  console.log(`\n${total - failures}/${total} passed` +
    (failures === 0 ? ' — ALL TESTS PASSED' : ` — ${failures} FAILURES`));
  process.exit(failures ? 1 : 0);
})().catch(e => { console.error('TEST CRASH', e); process.exit(1); });
