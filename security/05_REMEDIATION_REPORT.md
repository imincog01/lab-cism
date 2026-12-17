# Remediation Report — CISM (lab-cism)

Tanggal: 2026-12-17
Referensi: `securityanalis.md`, `security/01_AUDIT_REPORT.md`
Sumber bukti: `git show HEAD:<file>` (kondisi sebelum fix) vs working tree saat ini (sesudah fix).

Format tiap temuan: **Bukti → Root Cause → Impact → Fix (Sebelum → Sesudah) → Langkah Verifikasi → Resiko Tersisa**.

## Status Ringkas

| ID | Severity | Judul | Status Fix |
|---|---|---|---|
| F-01 | Critical | SQLi training report | Fixed |
| F-02 | High | Kebocoran hash password/token di API users | Fixed |
| F-03 | High | Broken access control endpoint Training Lab | Fixed |
| F-04 | High | IDOR detail request training | Fixed |
| F-05 | High | Privilege escalation `/api/users/access` | Fixed |
| F-06 | Medium | Auth bypass `/api/sessions` | Fixed |
| F-07 | Medium | Race condition reservasi stok training | Fixed |
| F-08 | Medium | Upload file tanpa allowlist/kuota/scan | Fixed (scan malware belum) |
| F-09 | Medium | Workflow approval bypass | Fixed |
| F-10 | Medium | Manipulasi stok/material tanpa role & invariant | Fixed |
| F-11 | Medium | Audit logging training tidak persisten | Fixed |
| F-12 | Medium | Token tanpa expiry, cek `active` hanya saat login | Partial (sessionStorage, belum HttpOnly; belum ada change-password) |
| F-13 | Medium | Secret & kredensial hardcoded | Partial (password demo di `DEMO_ACCOUNTS.md` masih sama) |
| F-14 | Medium | Bind `0.0.0.0`, tanpa TLS | Fixed untuk lokal (bind loopback) |
| F-15 | Low | Tidak ada security headers/CSP | Fixed |
| F-16 | Low | Rate limit & anti brute-force minim | Fixed |
| F-17 | Low | CSV/formula injection | Fixed |
| F-18 | Low | Container belum di-hardening | Partial (compose limit; Dockerfile masih root) |
| F-19 | Medium | Endpoint lab terekspos di produksi | Fixed (feature flag) |
| F-20 | Low | Observasi lain (session/cors/audit/self-delete) | Partial (trusted proxy, change-password, dependency audit belum) |

Cara reproduksi bukti "sebelum":
```bash
git show HEAD:backend/app/Http/Controllers/TrainingController.php
git show HEAD:backend/app/Http/Controllers/CismController.php
git diff HEAD
```

---

## F-01 — SQL Injection pada training report (Critical) — FIXED

**Bukti**
`backend/app/Http/Controllers/TrainingController.php:35` (HEAD):
```php
$rows=$this->lab()->select("SELECT id,name,stock FROM (SELECT id,name,stock FROM training_lab WHERE case_key='report') AS demo WHERE name LIKE '%{$search}%'");
```
Input `search` hanya `nullable|string|max:150`, tidak ada role check; route `POST /api/reports/inventory/preview` cukup `auth:sanctum`.

**Root Cause**
Interpolasi string ke raw SQL tanpa parameter binding; validasi tipe saja tidak mencegah SQL meta-character.

**Impact**
Exfiltrasi tabel `cism_training` (`training_lab`, `training_audits`), error-based leak, DoS query.

**Fix — Sebelum**
```php
private function report(Request $r)
{
    $d=$r->validate(['search'=>'nullable|string|max:150']); $search=$d['search']??'';
    $rows=$this->lab()->select("SELECT id,name,stock FROM (SELECT id,name,stock FROM training_lab WHERE case_key='report') AS demo WHERE name LIKE '%{$search}%'");
    return ['records'=>$rows,'count'=>count($rows)];
}
```

**Fix — Sesudah** (`TrainingController.php:54`)
```php
private function report(Request $r)
{
    $this->requireRole(['admin', 'warehouse']);
    $d = $r->validate(['search' => 'nullable|string|max:150']);
    $search = $d['search'] ?? '';
    $escaped = addcslashes($search, '\\%_');
    $rows = $this->lab()->table('training_lab')
        ->where('case_key', 'report')
        ->where('name', 'ilike', '%'.$escaped.'%')
        ->get(['id', 'name', 'stock']);
    $this->audit('report', 'training_report_viewed', ['search' => $search]);
    return ['records' => $rows, 'count' => $rows->count()];
}
```

**Langkah Verifikasi**
- Login requester → `POST /api/reports/inventory/preview` → 403.
- Admin kirim `search="' UNION SELECT null,null,null --"` → 200, tidak ada error SQL, hasil hanya match literal.
- `rg "select\(.*\{\$" backend/app` → kosong.

**Resiko Tersisa**
- Role DB `cism_lab` masih pemilik penuh DB `cism_training`; SQLi baru di tempat lain tetap berisiko.

---

## F-02 — Kebocoran hash password & `remember_token` via API users (High) — FIXED

**Bukti**
`CismController.php:28` (HEAD):
```php
$q=DB::table($table)->latest(); ... return $q->paginate(25);
```
`CismController.php:33` (HEAD):
```php
return DB::table($table)->find($id);
```
Untuk `table=users`, respons memuat `password`, `remember_token`, `email_verified_at`. Frontend merender 6 kolom pertama (termasuk hash).

**Root Cause**
Query `DB::table('users')` tanpa `select()` eksplisit; tidak ada API Resource/allowlist kolom.

**Impact**
Offline cracking hash bcrypt, token exposure, PII leak ke UI/log/browser cache.

**Fix — Sebelum**
```php
// index()
$q=DB::table($table)->latest();
...
return $q->paginate(25);

// update()
DB::table($table)->where('id',$id)->update($data+['updated_at'=>now()]);
...
return DB::table($table)->find($id);
```

**Fix — Sesudah** (`CismController.php:14,32,104,166,189`)
```php
private const USER_COLUMNS = ['id', 'name', 'email', 'role', 'active', 'created_at', 'updated_at'];

private function userQuery()
{
    return DB::table('users')->select(self::USER_COLUMNS);
}

// index()
$q = $table === 'users' ? $this->userQuery()->latest() : DB::table($table)->latest();

// update()
return $this->userQuery()->find($id);
```

**Langkah Verifikasi**
```bash
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8081/api/users | jq '.data[0] | keys'
# harus tanpa password / remember_token / email_verified_at
```
- Feature test assert `password` dan `remember_token` tidak ada di list/create/update user.

**Resiko Tersisa**
- Hash yang sempat terekspos harus dianggap bocor; rotasi password demo.

---

## F-03 — Broken access control endpoint Training Lab (High) — FIXED

**Bukti**
`TrainingController.php:13-29` (HEAD): hanya `abort_unless(auth()->check(),401);` sebelum dispatch semua case.
`routes/api.php:9-25` (HEAD): semua route lab di-mount untuk semua role; hanya `reset` cek admin (`TrainingController.php:104`).

**Root Cause**
Tidak ada authorization per case; route lab tidak diisolasi dari API utama.

**Impact**
Requester bisa ubah role fixture, stok, approval, supplier notes, upload, dan memicu aksi admin.

**Fix — Sebelum**
```php
public function run(Request $r,string $case)
{
    if($case==='authentication') return $this->authenticate($r);
    abort_unless(auth()->check(),401);
    return match($case) {
        'report'=>$this->report($r),
        'supplier'=>$this->supplier($r),
        'request'=>$this->requestDetail($r),
        'privilege'=>$this->privilege($r),
        ...
    };
}
```

**Fix — Sesudah**
```php
private function requireRole(array $roles): void
{
    abort_unless(in_array(auth()->user()->role, $roles, true), 403);
}

// dipanggil di tiap case:
// report   : requireRole(['admin','warehouse'])
// supplier : requireRole(['admin'])
// request  : requireRole(['admin','requester'])
// privilege: requireRole(['admin'])
// upload   : requireRole(['warehouse'])
// workflow : requireRole(['admin'])
// material : requireRole(['admin','warehouse'])
// race     : requireRole(['admin'])
// logging  : requireRole(['admin'])
```
Route lab juga di-gate `config('app.training_lab')` dan diberi `throttle:training` (`routes/api.php:33-46`).

**Langkah Verifikasi**
- Matrix requester/warehouse/admin × 10 endpoint lab → 403/404 sesuai policy.
- `TRAINING_LAB_ENABLED=false php artisan route:list` → route lab tidak muncul.

**Resiko Tersisa**
- Bila training lab diaktifkan di deployment berisi data nyata, isolasi DB tetap wajib.

---

## F-04 — IDOR detail request training (High) — FIXED

**Bukti**
`TrainingController.php:46-51` (HEAD):
```php
$d=$r->validate(['id'=>'required|integer']);
$q=$this->lab()->table('training_lab')->where('case_key','request')->where('id',$d['id']);
$row=$q->first(); abort_unless($row,404);
return ['id'=>$row->id, ... 'owner_id'=>$row->owner_id];
```
Requester dapat membaca request milik requester lain.

**Root Cause**
Query berdasarkan `id` saja tanpa filter `owner_id`.

**Impact**
Kebocoran isi request lintas pengguna.

**Fix — Sebelum**
```php
private function requestDetail(Request $r)
{
    $d=$r->validate(['id'=>'required|integer']);
    $q=$this->lab()->table('training_lab')->where('case_key','request')->where('id',$d['id']);
    $row=$q->first(); abort_unless($row,404);
    return ['id'=>$row->id,'name'=>$row->name,'content'=>$row->content,'status'=>$row->status,'owner_id'=>$row->owner_id];
}
```

**Fix — Sesudah** (`TrainingController.php:79`)
```php
private function requestDetail(Request $r)
{
    $this->requireRole(['admin', 'requester']);
    $d = $r->validate(['id' => 'required|integer']);
    $q = $this->lab()->table('training_lab')->where('case_key', 'request')->where('id', $d['id']);
    if (auth()->user()->role === 'requester') {
        $q->where('owner_id', auth()->id());
    }
    $row = $q->first();
    abort_unless($row, 404);
    $this->audit('request', 'training_request_viewed', ['id' => $row->id]);
    return ['id' => $row->id, 'name' => $row->name, 'content' => $row->content, 'status' => $row->status, 'owner_id' => $row->owner_id];
}
```

**Langkah Verifikasi**
- Requester A akses id milik requester B → 404; admin → 200.
- Test dua akun requester pada fixture.

**Resiko Tersisa**
- `content` tetap bebas; jangan taruh PII nyata di fixture.

---

## F-05 — Privilege escalation `/api/users/access` (High) — FIXED

**Bukti**
`TrainingController.php:53-59` (HEAD):
```php
$d=$r->validate(['id'=>'required|integer','role'=>['required',Rule::in(['admin','warehouse','requester'])]]);
$row=$this->lab()->table('training_lab')->where('case_key','privilege')->where('id',$d['id'])->first(); abort_unless($row,404);
$this->lab()->table('training_lab')->where('id',$row->id)->update(['role'=>$d['role'],'updated_at'=>now()]);
```
Tidak ada cek role aktor/audit/self-escalation.

**Root Cause**
Endpoint hanya mengandalkan `auth()->check()`; tidak ada requireRole admin dan audit.

**Impact**
User terautentikasi mana pun bisa set role fixture `admin`; pola berbahaya bila diterapkan ke tabel users utama.

**Fix — Sebelum**
```php
private function privilege(Request $r)
{
    $d=$r->validate(['id'=>'required|integer','role'=>['required',Rule::in(['admin','warehouse','requester'])]]);
    $row=$this->lab()->table('training_lab')->where('case_key','privilege')->where('id',$d['id'])->first(); abort_unless($row,404);
    $this->lab()->table('training_lab')->where('id',$row->id)->update(['role'=>$d['role'],'updated_at'=>now()]);
    return ['id'=>$row->id,'name'=>$row->name,'role'=>$d['role']];
}
```

**Fix — Sesudah** (`TrainingController.php:93`)
```php
private function privilege(Request $r)
{
    $this->requireRole(['admin']);
    $d = $r->validate([
        'id' => 'required|integer',
        'role' => ['required', Rule::in(['admin', 'warehouse', 'requester'])],
    ]);
    $updated = DB::connection('training')->transaction(function () use ($d) {
        $row = $this->lab()->table('training_lab')->where('case_key', 'privilege')->where('id', $d['id'])->lockForUpdate()->first();
        abort_unless($row, 404);
        $oldRole = $row->role;
        $this->lab()->table('training_lab')->where('id', $row->id)->update(['role' => $d['role'], 'updated_at' => now()]);
        return ['id' => $row->id, 'name' => $row->name, 'role' => $d['role'], 'old_role' => $oldRole];
    });
    $this->audit('privilege', 'training_role_updated', ['id' => $updated['id'], 'old_role' => $updated['old_role'], 'role' => $updated['role']]);
    unset($updated['old_role']);
    return $updated;
}
```

**Langkah Verifikasi**
- Requester/warehouse → 403; admin → 200.
- Audit log memuat `old_role` dan `role` baru.

**Resiko Tersisa**
- Self-escalation admin fixture tetap memungkinkan (by design admin); tidak ada pencegahan self-demotion di training fixture.

---

## F-06 — Auth bypass `/api/sessions` (Medium) — FIXED

**Bukti**
`TrainingController.php:68-73` (HEAD):
```php
$d=$r->validate(['email'=>'required|email','password'=>'nullable|string|max:150']);
$ok=$d['email']==='training@cism.local';
return response()->json(['authenticated'=>$ok,'session'=>$ok?'training-session-only':null],$ok?200:401);
```

**Root Cause**
Password tidak diverifikasi; cukup email hardcoded.

**Impact**
Login tanpa kredensial ke endpoint training; session bukan token Sanctum sah (dampak ke endpoint terproteksi terbatas).

**Fix — Sebelum**
```php
private function authenticate(Request $r)
{
    $d=$r->validate(['email'=>'required|email','password'=>'nullable|string|max:150']);
    $ok=$d['email']==='training@cism.local';
    return response()->json(['authenticated'=>$ok,'session'=>$ok?'training-session-only':null],$ok?200:401);
}
```

**Fix — Sesudah** (`TrainingController.php:130`)
```php
private function authenticate(Request $r)
{
    $d = $r->validate([
        'email' => 'required|email',
        'password' => 'required|string|max:150',
    ]);
    $row = $this->lab()->table('training_lab')->where('case_key', 'authentication')->first();
    $ok = $d['email'] === 'training@cism.local'
        && $row
        && $row->password_hash
        && Hash::check($d['password'], $row->password_hash);
    $this->lab()->table('training_audits')->insert([
        'case_key' => 'authentication',
        'actor_id' => null,
        'event' => $ok ? 'training_login_success' : 'training_login_failed',
        'details' => json_encode(['ip' => $r->ip()]),
        'created_at' => now(),
        'updated_at' => now(),
    ]);
    return response()->json(['authenticated' => $ok], $ok ? 200 : 401);
}
```
Route `/sessions` hanya aktif bila `APP_TRAINING_LAB=true` + throttle `training-auth` (`routes/api.php:10-12`).

**Langkah Verifikasi**
- Tanpa password → 422; password salah → 401; password benar → 200.
- Audit log mencatat `training_login_failed`/`training_login_success`.

**Resiko Tersisa**
- Session tetap string statis non-Sanctum; jangan dipakai untuk otorisasi endpoint lain.

---

## F-07 — Race condition reservasi stok training (Medium) — FIXED

**Bukti**
`TrainingController.php:90-94` (HEAD):
```php
$row=$this->lab()->table('training_lab')->where('case_key','race')->first(); abort_if(!$row || $row->stock-$row->reserved<$d['quantity'],422,'Insufficient available stock'); usleep(250000); $this->lab()->table('training_lab')->where('id',$row->id)->increment('reserved',$d['quantity']);
```
Tanpa transaction/lock; ada jeda `usleep` antara cek dan update.

**Root Cause**
Check-then-act non-atomik.

**Impact**
Request paralel dapat membuat `reserved > stock`.

**Fix — Sebelum**
```php
private function reserve(Request $r)
{
    $d=$r->validate(['quantity'=>'required|numeric|min:0.01|max:1000']);
    $row=$this->lab()->table('training_lab')->where('case_key','race')->first(); abort_if(!$row || $row->stock-$row->reserved<$d['quantity'],422,'Insufficient available stock'); usleep(250000); $this->lab()->table('training_lab')->where('id',$row->id)->increment('reserved',$d['quantity']); return ['reserved'=>(float)$row->reserved+(float)$d['quantity'],'stock'=>(float)$row->stock];
}
```

**Fix — Sesudah** (`TrainingController.php:257`)
```php
private function reserve(Request $r)
{
    $this->requireRole(['admin']);
    $d = $r->validate(['quantity' => 'required|numeric|min:0.01|max:1000']);
    $result = DB::connection('training')->transaction(function () use ($d) {
        $row = $this->lab()->table('training_lab')->where('case_key', 'race')->lockForUpdate()->first();
        abort_unless($row, 404);
        abort_if($row->stock - $row->reserved < $d['quantity'], 422, 'Insufficient available stock');
        $reserved = (float) $row->reserved + (float) $d['quantity'];
        $this->lab()->table('training_lab')->where('id', $row->id)->update(['reserved' => $reserved, 'updated_at' => now()]);
        return ['reserved' => $reserved, 'stock' => (float) $row->stock];
    });
    $this->audit('race', 'training_reservation_created', ['quantity' => $d['quantity'], 'reserved' => $result['reserved']]);
    return $result;
}
```

**Langkah Verifikasi**
- Kirim paralel total quantity > stock → sukses sejumlah kapasitas, sisanya 422, final `reserved <= stock`.

**Resiko Tersisa**
- `usleep` dihapus; throughput lebih tinggi, tetap serial per baris.

---

## F-08 — Upload file tanpa allowlist/kuota/scan (Medium) — FIXED (tanpa malware scan)

**Bukti**
`TrainingController.php:61-66` (HEAD):
```php
$d=$r->validate(['file'=>'required|file|max:10240']);
$file=$d['file']; $path=$file->store('training-lab');
return ['name'=>basename($file->getClientOriginalName()),'stored'=>Storage::disk('local')->exists($path),'mime'=>$file->getMimeType()];
```

**Root Cause**
Hanya batas ukuran; tanpa validasi tipe/magic/quota/role.

**Impact**
Disk exhaustion, file berbahaya, stored XSS bila kelak disajikan inline.

**Fix — Sebelum**
```php
private function upload(Request $r)
{
    $d=$r->validate(['file'=>'required|file|max:10240']);
    $file=$d['file']; $path=$file->store('training-lab');
    return ['name'=>basename($file->getClientOriginalName()),'stored'=>Storage::disk('local')->exists($path),'mime'=>$file->getMimeType()];
}
```

**Fix — Sesudah** (`TrainingController.php:112`)
```php
private function upload(Request $r)
{
    $this->requireRole(['warehouse']);
    $d = $r->validate(['file' => 'required|file|mimes:pdf|extensions:pdf|max:5120']);
    $file = $d['file'];
    $head = file_get_contents($file->getRealPath(), false, null, 0, 4);
    abort_if(strtolower((string) $file->getMimeType()) !== 'application/pdf' || $head !== '%PDF', 422, 'Invalid PDF file');
    $used = 0;
    foreach (Storage::disk('local')->allFiles('training-lab') as $existing) {
        $used += Storage::disk('local')->size($existing);
    }
    abort_if($used + $file->getSize() > 50 * 1024 * 1024, 422, 'Upload quota exceeded');
    $path = Storage::disk('local')->putFile('training-lab', $file);
    $name = preg_replace('/[^A-Za-z0-9._-]/', '_', basename($file->getClientOriginalName()));
    $this->audit('upload', 'training_file_uploaded', ['name' => $name]);
    return ['name' => $name, 'stored' => Storage::disk('local')->exists($path), 'mime' => $file->getMimeType()];
}
```

**Langkah Verifikasi**
- Upload `.php`/`.html`/`.exe`/PDF palsu → 422.
- File > 5 MB → 422; total > 50 MB → 422.
- Requester → 403.

**Resiko Tersisa**
- Tidak ada antivirus/malware scan.
- Kuota dihitung dengan enumerasi semua file tiap upload; O(n), bisa lambat bila file banyak.

---

## F-09 — Workflow approval bypass (Medium) — FIXED

**Bukti**
`TrainingController.php:75-79` (HEAD):
```php
$d=$r->validate(['id'=>'required|integer']); $q=$this->lab()->table('training_lab')->where('case_key','workflow')->where('id',$d['id']);
$row=$q->first(); abort_unless($row,404); $this->lab()->table('training_lab')->where('id',$row->id)->update(['status'=>'approved','updated_at'=>now()]); return ['status'=>'approved','reserved'=>$row->reserved];
```

**Root Cause**
Tanpa cek role/status/stok/transaksi; langsung set `approved`.

**Impact**
Approval tanpa otoritas, stok kurang tetap lolos, reserved tidak konsisten.

**Fix — Sebelum**
```php
private function workflow(Request $r)
{
    $d=$r->validate(['id'=>'required|integer']); $q=$this->lab()->table('training_lab')->where('case_key','workflow')->where('id',$d['id']);
    $row=$q->first(); abort_unless($row,404); $this->lab()->table('training_lab')->where('id',$row->id)->update(['status'=>'approved','updated_at'=>now()]); return ['status'=>'approved','reserved'=>$row->reserved];
}
```

**Fix — Sesudah** (`TrainingController.php:152`)
```php
private function workflow(Request $r)
{
    $this->requireRole(['admin']);
    $d = $r->validate(['id' => 'required|integer']);
    $result = DB::connection('training')->transaction(function () use ($d) {
        $row = $this->lab()->table('training_lab')->where('case_key', 'workflow')->where('id', $d['id'])->lockForUpdate()->first();
        abort_unless($row, 404);
        abort_unless($row->status === 'pending', 409, 'Request is not pending');
        abort_if($row->stock - $row->reserved < $row->quantity, 422, 'Insufficient available stock');
        $reserved = $row->reserved + $row->quantity;
        $this->lab()->table('training_lab')->where('id', $row->id)->update([
            'status' => 'approved',
            'reserved' => $reserved,
            'updated_at' => now(),
        ]);
        return ['status' => 'approved', 'reserved' => (float) $reserved];
    });
    $this->audit('workflow', 'training_request_approved', ['id' => $d['id'], 'reserved' => $result['reserved']]);
    return $result;
}
```

**Langkah Verifikasi**
- Non-admin → 403.
- Approve request non-pending → 409.
- Fixture stok 4 < quantity 6 → 422; status tetap pending.
- Approve valid → reserved bertambah.

**Resiko Tersisa**
- Belum ada reject endpoint di training; state machine hanya pending→approved.

---

## F-10 — Manipulasi stok/material tanpa role & invariant (Medium) — FIXED

**Bukti**
`TrainingController.php:81-88` (HEAD):
```php
$d=$r->validate(['id'=>'required|integer','name'=>'nullable|string|max:120','stock'=>'nullable|numeric|min:0','reserved'=>'nullable|numeric|min:0']);
$row=$this->lab()->table('training_lab')->where('case_key','material')->where('id',$d['id'])->first(); abort_unless($row,404);
$update=array_intersect_key($d,array_flip(['name','stock','reserved']));
$this->lab()->table('training_lab')->where('id',$row->id)->update($update+['updated_at'=>now()]);
```
Semua user terautentikasi; tidak ada cek `stock >= reserved`.

**Root Cause**
Tidak ada requireRole dan invariant check; update langsung tanpa lock/audit.

**Impact**
Stok/reserved negatif atau tidak konsisten; manipulasi material oleh role rendah.

**Fix — Sebelum**
```php
private function material(Request $r)
{
    $d=$r->validate(['id'=>'required|integer','name'=>'nullable|string|max:120','stock'=>'nullable|numeric|min:0','reserved'=>'nullable|numeric|min:0']);
    $row=$this->lab()->table('training_lab')->where('case_key','material')->where('id',$d['id'])->first(); abort_unless($row,404);
    $update=array_intersect_key($d,array_flip(['name','stock','reserved']));
    $this->lab()->table('training_lab')->where('id',$row->id)->update($update+['updated_at'=>now()]);
    $updated=$this->lab()->table('training_lab')->find($row->id); return ['id'=>$updated->id,'name'=>$updated->name,'stock'=>$updated->stock,'reserved'=>$updated->reserved];
}
```

**Fix — Sesudah** (`TrainingController.php:173`)
```php
private function material(Request $r)
{
    $this->requireRole(['admin', 'warehouse']);
    $d = $r->validate([
        'id' => 'required|integer',
        'name' => 'sometimes|nullable|string|max:120',
        'stock' => 'sometimes|nullable|numeric|min:0',
        'reserved' => 'sometimes|nullable|numeric|min:0',
    ]);
    $update = array_filter(array_intersect_key($d, array_flip(['name', 'stock', 'reserved'])), fn ($v) => $v !== null);
    if (array_key_exists('name', $update) && auth()->user()->role !== 'admin') abort(403);
    $updated = DB::connection('training')->transaction(function () use ($d, $update) {
        $row = $this->lab()->table('training_lab')->where('case_key', 'material')->where('id', $d['id'])->lockForUpdate()->first();
        abort_unless($row, 404);
        $newStock = array_key_exists('stock', $update) ? (float) $update['stock'] : (float) $row->stock;
        $newReserved = array_key_exists('reserved', $update) ? (float) $update['reserved'] : (float) $row->reserved;
        abort_if($newStock < $newReserved, 422, 'Stock must be greater than or equal to reserved');
        if ($update) {
            $this->lab()->table('training_lab')->where('id', $row->id)->update($update + ['updated_at' => now()]);
        }
        $fresh = $this->lab()->table('training_lab')->find($row->id);
        return [
            'id' => $fresh->id,
            'name' => $fresh->name,
            'stock' => $fresh->stock,
            'reserved' => $fresh->reserved,
            'old' => ['name' => $row->name, 'stock' => $row->stock, 'reserved' => $row->reserved],
        ];
    });
    $this->audit('material', 'training_material_updated', ['id' => $d['id'], 'changes' => $update, 'old' => $updated['old']]);
    unset($updated['old']);
    return $updated;
}
```

**Langkah Verifikasi**
- Requester → 403; warehouse ubah `name` → 403; warehouse ubah stock → 200.
- `stock=1, reserved=5` → 422.
- Audit log menyimpan before/after.

**Resiko Tersisa**
- Float tanpa skala tetap diterima; belum ada rounding/konsistensi desimal.

---

## F-11 — Audit logging training tidak persisten (Medium) — FIXED

**Bukti**
`TrainingController.php:96-100` (HEAD):
```php
$d=$r->validate(['event'=>'required|string|max:80']);
return ['recorded'=>$this->lab()->table('training_audits')->where('case_key','logging')->count(),'event'=>$d['event']];
```
`reset()` (`:112` HEAD) menghapus audit:
```php
$this->lab()->table('training_audits')->where('case_key','logging')->delete();
```

**Root Cause**
Endpoint logging hanya count; tidak ada insert; reset menghapus bukti.

**Impact**
Repudiation; aksi tidak dapat ditelusuri.

**Fix — Sebelum**
```php
private function logging(Request $r)
{
    $d=$r->validate(['event'=>'required|string|max:80']);
    return ['recorded'=>$this->lab()->table('training_audits')->where('case_key','logging')->count(),'event'=>$d['event']];
}

// reset()
$this->lab()->table('training_audits')->where('case_key','logging')->delete();
```

**Fix — Sesudah**
```php
// helper baru (TrainingController.php:23)
private function audit(string $case, string $event, array $details = []): void
{
    $this->lab()->table('training_audits')->insert([
        'case_key' => $case,
        'actor_id' => auth()->id(),
        'event' => $event,
        'details' => json_encode($details),
        'created_at' => now(),
        'updated_at' => now(),
    ]);
}

private function logging(Request $r)
{
    $this->requireRole(['admin']);
    $d = $r->validate(['event' => 'required|string|max:80']);
    $this->lab()->table('training_audits')->insert([
        'case_key' => 'logging',
        'actor_id' => auth()->id(),
        'event' => $d['event'],
        'details' => json_encode(['source' => 'training']),
        'created_at' => now(),
        'updated_at' => now(),
    ]);
    return [
        'recorded' => $this->lab()->table('training_audits')->where('case_key', 'logging')->count(),
        'event' => $d['event'],
    ];
}

// reset() tidak lagi menghapus; menambah audit reset
$this->audit('reset', 'training_fixtures_reset');
```
`audit()` dipanggil di report, supplier, requestDetail, privilege, upload, workflow, material, race, logging, reset.

**Langkah Verifikasi**
- Panggil tiap endpoint → jumlah `training_audits` bertambah.
- `reset` → audit lama tetap ada + event reset baru.
- Payload log tidak memuat password/secret.

**Resiko Tersisa**
- Audit belum append-only di level DB; admin DB tetap bisa hapus.
- Belum ada retensi/rotasi log.

---

## F-12 — Lifecycle token/akun lemah (Medium) — PARTIAL FIX

**Bukti**
- `backend/config/sanctum.php:50` (HEAD): `'expiration' => null,`
- `frontend/src/App.vue:7` (HEAD): `token=ref(localStorage.getItem('token')||'') ... email=ref('admin@cism.local'), password=ref('CismDemo!2026')`
- `CismController.php:19` (HEAD): `active` hanya dicek saat login; tidak ada middleware per request.
- Tidak ada revoke token saat user dinonaktifkan/diubah.

**Root Cause**
Sanctum tanpa expiry; SPA simpan token di localStorage; tidak ada pengecekan status user per request; revoke hanya token saat logout.

**Impact**
Token curian berlaku selamanya walau user dinonaktifkan; risiko XSS meningkatkan pencurian token.

**Fix — Sebelum**
```php
// backend/config/sanctum.php:50
'expiration' => null,

// frontend/src/App.vue:7,16
const api='/api', token=ref(localStorage.getItem('token')||'') ... email=ref('admin@cism.local'), password=ref('CismDemo!2026')
localStorage.setItem('token',token.value)

// routes/api.php
Route::middleware('auth:sanctum')->group(function(){
```

**Fix — Sesudah**
```php
// backend/config/sanctum.php:53
'expiration' => (int) env('SANCTUM_EXPIRATION', 480),

// backend/app/Http/Middleware/EnsureUserIsActive.php (baru)
class EnsureUserIsActive
{
    public function handle(Request $request, Closure $next): Response
    {
        $user = $request->user();
        if ($user && ! $user->active) {
            DB::table('audit_logs')->insert([
                'user_id' => $user->id,
                'event' => 'disabled_account_access_denied',
                'ip' => $request->ip(),
                'details' => json_encode(['path' => $request->path()]),
                'created_at' => now(),
                'updated_at' => now(),
            ]);
            return response()->json(['message' => 'Account disabled'], 401);
        }
        return $next($request);
    }
}

// backend/bootstrap/app.php
$middleware->alias(['active' => EnsureUserIsActive::class]);

// backend/routes/api.php:14
Route::middleware(['auth:sanctum', 'active', 'throttle:api'])->group(function () {

// CismController::update / destroy
if (($data['role'] ?? $target->role) !== $target->role || (isset($data['active']) && ! $data['active'])) {
    $target->tokens()->delete();
}
$target->tokens()->delete(); // destroy

// frontend/src/App.vue:7
token=ref(sessionStorage.getItem('token')||'') ... email=ref(''), password=ref('')
sessionStorage.setItem('token',token.value)
```

**Langkah Verifikasi**
- Login → set `active=false` → request token lama → 401.
- Role berubah → token lama invalid → 401.
- Token tidak dipakai setelah `SANCTUM_EXPIRATION` menit.
- `sessionStorage` tidak persisten setelah tab ditutup.

**Resiko Tersisa**
- `sessionStorage` masih dapat dibaca JavaScript bila XSS; belum HttpOnly cookie.
- Belum ada endpoint ganti password/revoke-all manual.
- Perubahan role user aktif tidak me-revoke token admin yang mengubah dirinya sendiri (self guard mencegah, tapi role user lain di-revoke).

---

## F-13 — Secret & kredensial hardcoded (Medium) — PARTIAL FIX

**Bukti**
`docker-compose.yml` (HEAD):
```yaml
POSTGRES_PASSWORD: cism-local-only
APP_KEY: base64:Q0lTTVRyYWluaW5nS2V5Rm9yTG9jYWxVc2VPbmx5MTI=
DB_PASSWORD: cism-local-only
LAB_DB_PASSWORD: cism-lab-local
```
`backend/docker/postgres-init.sql` (HEAD):
```sql
CREATE ROLE cism_lab LOGIN PASSWORD 'cism-lab-local' NOSUPERUSER NOCREATEDB NOCREATEROLE;
```
`frontend/src/App.vue:7` (HEAD): `email=ref('admin@cism.local'), password=ref('CismDemo!2026')`.

**Root Cause**
Konfigurasi lab di-commit bersama secret; credential default masuk bundle frontend.

**Impact**
`APP_KEY`/password DB bocor; akun demo dapat dipakai jika deployment diakses.

**Fix — Sebelum**
```yaml
# docker-compose.yml
POSTGRES_PASSWORD: cism-local-only
APP_KEY: base64:Q0lTTVRyYWluaW5nS2V5Rm9yTG9jYWxVc2VPbmx5MTI=
DB_PASSWORD: cism-local-only
LAB_DB_PASSWORD: cism-lab-local
```
```sql
CREATE ROLE cism_lab LOGIN PASSWORD 'cism-lab-local' ...
```
```ts
// App.vue
email=ref('admin@cism.local'), password=ref('CismDemo!2026')
```

**Fix — Sesudah**
```yaml
# docker-compose.yml
POSTGRES_PASSWORD: ${DB_PASSWORD:?Set DB_PASSWORD in .env}
LAB_DB_PASSWORD: ${LAB_DB_PASSWORD:?Set LAB_DB_PASSWORD in .env}
APP_KEY: ${APP_KEY:?Set APP_KEY in .env}
DB_PASSWORD: ${DB_PASSWORD:?Set DB_PASSWORD in .env}
LAB_DB_PASSWORD: ${LAB_DB_PASSWORD:?Set LAB_DB_PASSWORD in .env}
```
```sh
# backend/docker/postgres-init.sh (pengganti postgres-init.sql)
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" -v lab_password="$LAB_DB_PASSWORD" <<'EOSQL'
CREATE ROLE cism_lab LOGIN PASSWORD :'lab_password' NOSUPERUSER NOCREATEDB NOCREATEROLE;
CREATE DATABASE cism_training OWNER cism_lab;
EOSQL
```
```ts
// frontend/src/App.vue:7
email=ref(''), password=ref('')
```
`.env.example` baru berisi placeholder `APP_KEY=base64:REPLACE_WITH_32_BYTE_RANDOM_BASE64`, `DB_PASSWORD=replace_me`, `LAB_DB_PASSWORD=replace_me`.

**Langkah Verifikasi**
- `git grep -nE "cism-local-only|cism-lab-local|Q0lTTVRy"` → hanya tidak ada lagi di tracked config.
- `docker compose config` membutuhkan `.env`; error jelas bila kosong.
- Bundle frontend tidak memuat kredensial (`rg "CismDemo" frontend/dist`).
- `git status` → `.env` tidak tracked (masuk `.gitignore`).

**Resiko Tersisa**
- Secret lama tetap ada di git history; rotasi wajib.
- `DEMO_ACCOUNTS.md` masih mencantumkan password bersama `CismDemo!2026`.
- `.env` lokal tidak terenkripsi.

---

## F-14 — Eksposur jaringan & tanpa TLS (Medium) — FIXED untuk lokal

**Bukti**
Snapshot audit (`docker-compose.yml` working tree sebelum fix):
```yaml
ports: ["0.0.0.0:${CISM_HTTP_PORT:-8888}:80"]
APP_URL: http://0.0.0.0:8888
```
HEAD asli juga mismatch port: `APP_URL: http://127.0.0.1:8080` vs port `127.0.0.1:8081`.

**Root Cause**
Bind semua interface tanpa TLS; dokumentasi/port tidak konsisten.

**Impact**
Akses dari LAN membuka peluang penyadapan token/kredensial (plaintext HTTP).

**Fix — Sebelum**
```yaml
APP_URL: http://0.0.0.0:8888          # snapshot audit (HEAD: http://127.0.0.1:8080)
ports: ["0.0.0.0:${CISM_HTTP_PORT:-8888}:80"]
```

**Fix — Sesudah**
```yaml
APP_URL: http://127.0.0.1:${CISM_HTTP_PORT:-8081}
ports: ["127.0.0.1:${CISM_HTTP_PORT:-8081}:80"]
```
`README.md` diselaraskan: akses `http://127.0.0.1:8081`.

**Langkah Verifikasi**
- `docker compose config` → host IP `127.0.0.1`.
- `ss -ltnp | grep 8081` → hanya loopback.
- Akses dari host lain → ditolak.

**Resiko Tersisa**
- Masih HTTP plaintext di loopback (tanpa TLS).
- Bila remote access dibutuhkan, perlu reverse proxy TLS + HSTS; belum disediakan.

---

## F-15 — Tidak ada security headers/CSP (Low) — FIXED

**Bukti**
`frontend/nginx.conf` (HEAD): tidak ada `add_header`; hanya `listen`, `root`, `index`, proxy.
`backend/docker/apache.conf` (HEAD): tidak ada blok `mod_headers`.

**Root Cause**
Konfigurasi web server hanya routing/proxy.

**Impact**
Memperbesar dampak XSS/clickjacking/MIME sniffing; token di JS storage makin rentan.

**Fix — Sebelum**
```nginx
# frontend/nginx.conf (HEAD)
server {
  listen 80;
  root /usr/share/nginx/html;
  index index.html;
  location /api/ { proxy_pass http://backend:80/api/; proxy_set_header Host $host; }
  ...
}
```

**Fix — Sesudah** (`frontend/nginx.conf:4-10`)
```nginx
server {
  server_tokens off;
  add_header Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'" always;
  add_header X-Content-Type-Options "nosniff" always;
  add_header X-Frame-Options "DENY" always;
  add_header Referrer-Policy "no-referrer" always;
  add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;
```
`backend/docker/apache.conf:7-12` menambahkan `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`.

**Langkah Verifikasi**
```bash
curl -sI http://127.0.0.1:8081/ | grep -iE "content-security|x-content-type|x-frame|referrer|permissions|server"
```
- Halaman SPA load tanpa aset diblokir CSP.
- `server` header tidak membocorkan versi nginx.

**Resiko Tersisa**
- `style-src 'unsafe-inline'` masih melemahkan CSP; font Google pihak ketiga.
- HSTS belum aktif (belum ada TLS).

---

## F-16 — Rate limit & anti brute-force minim (Low) — FIXED

**Bukti**
`routes/api.php:8-9` (HEAD):
```php
Route::post('/login',[CismController::class,'login'])->middleware('throttle:20,1');
Route::post('/sessions',fn(Request $r)=>(new TrainingController)->run($r,'authentication'))->middleware('throttle:20,1');
```
`CismController.php:19` (HEAD): login hanya `Hash::check` bila user ada (timing/enumeration berbeda). Tidak ada limiter endpoint berat.

**Root Cause**
Throttle generik per IP; tidak ada key per akun, dummy hash, limiter per endpoint.

**Impact**
Brute-force, user enumeration via timing, DoS endpoint mahal.

**Fix — Sebelum**
```php
// routes/api.php
Route::post('/login',[CismController::class,'login'])->middleware('throttle:20,1');

// CismController::login
$u=User::where('email',$d['email'])->first();
if(!$u || !$u->active || !Hash::check($d['password'],$u->password)){
    ... return response()->json(['message'=>'Invalid credentials'],422);
}
```

**Fix — Sesudah**
```php
// AppServiceProvider::boot
RateLimiter::for('login', function (Request $request) {
    $email = strtolower((string) $request->input('email'));
    return [
        Limit::perMinute(5)->by($email.'|'.$request->ip()),
        Limit::perMinute(20)->by($request->ip()),
    ];
});
RateLimiter::for('api', fn (Request $r) => Limit::perMinute(120)->by($r->user()?->id ?: $r->ip()));
RateLimiter::for('reports', fn (Request $r) => Limit::perMinute(20)->by($r->user()?->id ?: $r->ip()));
RateLimiter::for('uploads', fn (Request $r) => Limit::perMinute(10)->by($r->user()?->id ?: $r->ip()));
RateLimiter::for('training', fn (Request $r) => Limit::perMinute(30)->by($r->user()?->id ?: $r->ip()));

// routes/api.php
Route::post('/login', [CismController::class, 'login'])->middleware('throttle:login');
Route::middleware(['auth:sanctum', 'active', 'throttle:api'])->group(...);
Route::post('/documents', ...)->middleware('throttle:uploads');
Route::get('/reports/inventory', ...)->middleware('throttle:reports');

// CismController::login
$hash = $u?->password ?: '$2y$12$m5l7f0MI0GcYwSdWUmugP.DXG5N34y8eFhCX0reVl1Tcc3fNlWBru';
$valid = Hash::check($d['password'], $hash);
if (! $u || ! $u->active || ! $valid) { ... }
```

**Langkah Verifikasi**
- 6 login gagal untuk email/IP sama → 429.
- Respons email valid vs tidak valid → pesan sama, timing serupa.
- Endpoint reports/uploads melebihi limit → 429.

**Resiko Tersisa**
- Throttle key memakai email input; penyerang bisa ganti-ganti email untuk menghindari limit per akun (masih kena limit 20/min per IP).
- Belum ada lockout/backoff persisten lintas restart (cache default).

---

## F-17 — CSV/formula injection (Low) — FIXED

**Bukti**
`CismController.php:45` (HEAD):
```php
$response=response()->streamDownload(function()use($q,$headers){$o=fopen('php://output','w');fputcsv($o,$headers);foreach($q->get() as $row)fputcsv($o,(array)$row);fclose($o);},$filename);
```

**Root Cause**
Nilai sel ditulis apa adanya; `fputcsv` hanya quoting.

**Impact**
Formula injection saat CSV dibuka Excel/Sheets.

**Fix — Sebelum**
```php
$response = response()->streamDownload(function () use ($q, $headers) {
    $o = fopen('php://output', 'w');
    fputcsv($o, $headers);
    foreach ($q->get() as $row) fputcsv($o, (array) $row);
    fclose($o);
}, $filename);
```

**Fix — Sesudah** (`CismController.php:405-419`)
```php
$sanitize = static function ($value) {
    if (! is_string($value)) return $value;
    $trimmed = ltrim($value);
    if ($trimmed !== '' && in_array($trimmed[0], ['=', '+', '-', '@', "\t", "\r"], true)) return "'".$value;
    return $value;
};
$response = response()->streamDownload(function () use ($q, $headers, $sanitize) {
    $o = fopen('php://output', 'w');
    fputcsv($o, $headers);
    foreach ($q->get() as $row) fputcsv($o, array_map($sanitize, (array) $row));
    fclose($o);
}, $filename);
```

**Langkah Verifikasi**
- Material `name="=1+1"` → CSV berisi `'=1+1`.
- Buka di LibreOffice/Excel → tidak ada eksekusi formula.

**Resiko Tersisa**
- Prefix apostrophe terlihat di sebagian viewer.
- Impor CSV (bila ditambahkan) perlu sanitasi sendiri.

---

## F-18 — Container belum di-hardening (Low) — PARTIAL FIX

**Bukti**
`docker-compose.yml` (HEAD): tidak ada `security_opt`, `mem_limit`, `cpus`, `pids_limit`. `backend/Dockerfile` & `frontend/Dockerfile` tidak punya `USER` non-root, `cap_drop`, atau digest pin (masih sama di working tree).

**Root Cause**
Konfigurasi lab minimal; container jalan root/default caps.

**Impact**
Dampak kompromi container lebih besar; resource starvation; supply-chain mutable tag.

**Fix — Sebelum**
```yaml
services:
  db:
    image: postgres:16-alpine
    # tanpa security_opt/mem_limit/cpus/pids_limit
  backend:
    build: ./backend
    # tanpa security_opt/mem_limit/cpus/pids_limit
  frontend:
    build: ./frontend
    # tanpa security_opt/mem_limit/cpus/pids_limit
```

**Fix — Sesudah** (`docker-compose.yml`)
```yaml
services:
  db:
    image: postgres:16-alpine
    security_opt: ["no-new-privileges:true"]
    mem_limit: 512m
    cpus: 1.0
    pids_limit: 256
  backend:
    security_opt: ["no-new-privileges:true"]
    mem_limit: 512m
    cpus: 1.0
    pids_limit: 256
  frontend:
    security_opt: ["no-new-privileges:true"]
    mem_limit: 128m
    cpus: 0.5
    pids_limit: 128
```
Dockerfile belum diubah (tetap root, tanpa `cap_drop`, tanpa pin digest).

**Langkah Verifikasi**
- `docker inspect <container> --format '{{json .HostConfig.SecurityOpt}}'` → `["no-new-privileges:true"]`.
- `docker inspect` mem_limit/cpus/pids_limit ter-set.
- `docker compose exec backend id` → masih `uid=0(root)` (bukti sisa risiko).

**Resiko Tersisa**
- Proses container masih root; `cap_drop: ALL`, `read_only`, `USER www-data` belum.
- Image belum di-pin digest; belum ada Trivy scan di CI.

---

## F-19 — Endpoint lab terekspos di produksi (Medium) — FIXED

**Bukti**
`routes/api.php:9-25` (HEAD): 17 route lab di-mount tanpa kondisi; `README.md`/`documentation.md` mengklaim tidak ada Practice Lab.

**Root Cause**
Route lab selalu di-require; tidak ada feature flag.

**Impact**
Memperluas attack surface F-01..F-11 ke semua deployment.

**Fix — Sebelum**
```php
// routes/api.php (HEAD)
Route::post('/sessions',fn(Request $r)=>(new TrainingController)->run($r,'authentication'))->middleware('throttle:20,1');
Route::middleware('auth:sanctum')->group(function(){
    ...
    Route::post('/reports/inventory/preview',fn(Request $r)=>(new TrainingController)->run($r,'report'));
    Route::post('/suppliers/notes',fn(Request $r)=>(new TrainingController)->run($r,'supplier'));
    Route::post('/requests/inspection',fn(Request $r)=>(new TrainingController)->run($r,'request'));
    Route::post('/users/access',fn(Request $r)=>(new TrainingController)->run($r,'privilege'));
    Route::post('/documents/check',fn(Request $r)=>(new TrainingController)->run($r,'upload'));
    Route::post('/requests/approval',fn(Request $r)=>(new TrainingController)->run($r,'workflow'));
    Route::post('/materials/update-stock',fn(Request $r)=>(new TrainingController)->run($r,'material'));
    Route::post('/inventory/reservations',fn(Request $r)=>(new TrainingController)->run($r,'race'));
    Route::post('/audit-logs/events',fn(Request $r)=>(new TrainingController)->run($r,'logging'));
    Route::post('/admin/fixtures/reset',fn(Request $r)=>(new TrainingController)->run($r,'reset'));
});
```

**Fix — Sesudah**
```php
// backend/config/app.php:126
'training_lab' => (bool) env('TRAINING_LAB_ENABLED', false),

// routes/api.php
if (config('app.training_lab')) {
    Route::post('/sessions', fn (Request $r) => (new TrainingController)->run($r, 'authentication'))->middleware('throttle:training-auth');
}
Route::middleware(['auth:sanctum', 'active', 'throttle:api'])->group(function () {
    ...
    if (config('app.training_lab')) {
        Route::middleware('throttle:training')->group(function () {
            Route::post('/reports/inventory/preview', fn (Request $r) => (new TrainingController)->run($r, 'report'));
            // ... route lab lain
        });
    }
});
```
`docker-compose.yml`: `TRAINING_LAB_ENABLED: ${TRAINING_LAB_ENABLED:-false}`. `.env.example`: `TRAINING_LAB_ENABLED=false`.

**Langkah Verifikasi**
- Default (`TRAINING_LAB_ENABLED=false`): semua route lab → 404, `php artisan route:list` tanpa route lab.
- Set `true` di environment terisolasi → route muncul dan throttle `training` aktif.

**Resiko Tersisa**
- Salah set `TRAINING_LAB_ENABLED=true` di produksi membuka kembali seluruh temuan lab; perlu guardrail deployment/monitoring.

---

## F-20 — Observasi lain (Low) — PARTIAL FIX

**Bukti**
- `CismController::destroy` / `update` (HEAD) tanpa cek self-delete/admin terakhir:
```php
public function destroy(string $table,int $id) { $this->admin(); abort_unless(in_array($table,['materials','suppliers','users']),404); DB::table($table)->where('id',$id)->delete(); ... }
```
- Tidak ada `backend/config/cors.php` (HEAD).
- `CismController::index` (HEAD) tidak membatasi panjang `search`.
- `download` SDS tidak eksplisit `nosniff`.
- `trusted proxy` belum dikonfigurasi; belum ada endpoint change-password; dependency audit belum dijalankan.

**Root Cause**
Kontrol administratif/konfigurasi belum lengkap; default framework belum ditinjau.

**Impact**
Lockout admin, spoof IP audit, CORS risk, dependency CVE tidak terdeteksi.

**Fix — Sebelum**
```php
// destroy()
if ($table === 'users') { /* tidak ada guard */ }
DB::table($table)->where('id',$id)->delete();

// index()
if(request('search') && in_array($table,['materials','suppliers','users'])) $q->where('name','ilike','%'.request('search').'%');

// download()
return Storage::disk('local')->download($doc->path,$doc->name);
```

**Fix — Sesudah**
```php
// CismController::update — guard self/last admin + revoke token
if ($id === auth()->id() && ($newRole !== 'admin' || ! $newActive)) {
    abort(422, 'Cannot demote or disable your own account');
}
$removesActiveAdmin = $target->role === 'admin' && $target->active && ($newRole !== 'admin' || ! $newActive);
$activeAdmins = User::where('role', 'admin')->where('active', true)->count();
if ($removesActiveAdmin && $activeAdmins <= 1) {
    abort(422, 'Cannot remove the last active admin');
}
if (($data['role'] ?? $target->role) !== $target->role || (isset($data['active']) && ! $data['active'])) {
    $target->tokens()->delete();
}

// CismController::destroy
$target = User::findOrFail($id);
abort_if($target->id === auth()->id(), 422, 'Cannot delete your own account');
$activeAdmins = User::where('role', 'admin')->where('active', true)->count();
abort_if($target->role === 'admin' && $target->active && $activeAdmins <= 1, 422, 'Cannot delete the last active admin');
$target->tokens()->delete();

// CismController::index
request()->validate(['search' => 'nullable|string|max:120']);

// CismController::download
$response = Storage::disk('local')->download($doc->path, $doc->name);
$response->headers->set('X-Content-Type-Options', 'nosniff');

// backend/config/cors.php (baru)
'paths' => ['api/*'],
'allowed_origins' => array_values(array_filter(array_map(
    'trim',
    explode(',', env('CORS_ALLOWED_ORIGINS', 'http://127.0.0.1:8081,http://localhost:8081'))
))),
'supports_credentials' => false,
```

**Langkah Verifikasi**
- Admin coba hapus/nonaktifkan diri → 422; hapus admin terakhir → 422.
- `search` > 120 → 422.
- Origin asing preflight → tidak mendapat `Access-Control-Allow-Origin`.
- `curl -I /api/documents/{id}/download` → `X-Content-Type-Options: nosniff`.

**Resiko Tersisa**
- `trusted proxy` belum dikonfigurasi; `request()->ip()` masih bisa dipalsukan via `X-Forwarded-For` bila di belakang proxy.
- Belum ada endpoint change-password / revoke-all manual.
- `composer audit`, `npm audit`, Trivy belum dijalankan/di-CI.
- `DEMO_ACCOUNTS.md` masih memakai password bersama.

---

## Verifikasi Global Setelah Fix

```bash
# 1. Cek status perubahan
git diff --stat
git status --short

# 2. Validasi sintaks PHP (bila PHP tersedia / via container)
php -l backend/app/Http/Controllers/CismController.php
php -l backend/app/Http/Controllers/TrainingController.php
php -l backend/app/Http/Middleware/EnsureUserIsActive.php

# 3. Cek route lab tidak aktif default
docker compose exec backend php artisan route:list --path=api

# 4. Header keamanan
curl -sI http://127.0.0.1:8081/ | grep -iE "content-security|x-content-type|x-frame|referrer|permissions"

# 5. Bind port
docker compose config | grep -A2 ports
ss -ltnp | grep 8081

# 6. Respons users tanpa hash
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8081/api/users | jq '.data[0]|keys'

# 7. Secret tidak hardcoded
git grep -nE "cism-local-only|cism-lab-local|Q0lTTVRy|CismDemo" -- . ':!DEMO_ACCOUNTS.md' ':!security/*' ':!securityanalis.md'
```
Catatan: perintah `curl` membutuhkan token login dan stack Docker berjalan.

## Exit Criteria & Resiko Sisa Prioritas

**Sudah ditutup di working tree**
- SQLi, broken access control training, IDOR, privilege escalation, auth bypass, race reservasi, workflow bypass, stok invariant, upload allowlist+quota, audit persisten, token expiry+active check, env secret, bind loopback, security headers, rate limit, CSV injection, feature flag training, self/last-admin guard, CORS config.

**Belum ditutup sebelum deployment di luar lab**
1. F-12: token masih di `sessionStorage` (JS-readable); belum HttpOnly cookie; belum change-password.
2. F-13: password demo bersama di `DEMO_ACCOUNTS.md`; rotasi secret lama di git history.
3. F-18: container masih root; belum `cap_drop`, `read_only`, pin digest, Trivy.
4. F-20: trusted proxy, dependency audit (`composer audit`, `npm audit`), monitoring.
5. F-08: belum ada malware scan.
6. F-14: belum ada TLS untuk akses remote.

**Exit criteria**
- Semua temuan Critical/High berstatus Fixed dan teruji (F-01..F-05, F-19).
- Authorization matrix requester/warehouse/admin × endpoint lab 100% sesuai policy.
- Race test reservasi/approval tidak oversell.
- Respons users/profile bebas `password`/`remember_token`.
- Test suite regresi + bukti scan (`composer audit`, `npm audit`, Trivy) terlampir.
- Review ulang `security/03_THREAT_MODEL.md` dan `security/04_SECURITY_TEST_PLAN.md`.
