<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Storage;
use Illuminate\Validation\Rule;

/**
 * Training Lab controller (endpoint lab untuk pelatihan).
 *
 * PERUBAHAN PADA COMMIT REMEDIASI AUDIT (F-01 .. F-20):
 * Sebelumnya seluruh endpoint di sini hanya dicek `auth()->check()`, jadi bisa
 * dipanggil role apa pun, tanpa otorisasi, tanpa catatan audit, dan memakai
 * query yang di-interpolasi. Yang diubah pada commit ini:
 *
 *  - F-01  report()      : SQL di-interpolasi -> query builder + binding.
 *  - F-03  run()         : tiap case wajib lolos requireRole() (least privilege).
 *  - F-04  requestDetail(): filter owner_id untuk role requester (menutup IDOR).
 *  - F-05  privilege()   : admin-only + whitelist nilai role (anti privilege escalation).
 *  - F-06  authenticate(): password diverifikasi sungguhan via Hash::check().
 *  - F-07  reserve()     : transaksi + lockForUpdate (menutup race/TOCTOU).
 *  - F-08  upload()      : allowlist mimes:pdf + cek magic byte + kuota 50MB.
 *  - F-09  workflow()    : admin-only, status wajib 'pending', stok dicek & dikunci.
 *  - F-10  material()    : invariant stock >= reserved + audit nilai lama/baru.
 *  - F-11  audit()       : setiap akses kini dicatat ke tabel training_audits.
 *  - F-19  route lab     : di-gate config('app.training_lab'), mati di mode normal.
 *
 * Catatan: endpoint ini tetap "sengaja rentan" untuk latihan, tetapi hanya bila
 * TRAINING_LAB_ENABLED=true; di mode default (false) route-nya tidak terdaftar.
 */
class TrainingController extends Controller
{
    private function lab()
    {
        return DB::connection('training');
    }

    // F-03: helper otorisasi berbasis peran. Sebelumnya hanya ada cek auth,
    // sehingga Requester/Warehouse bisa memanggil endpoint admin (broken access control).
    private function requireRole(array $roles): void
    {
        abort_unless(in_array(auth()->user()->role, $roles, true), 403);
    }

    // F-11: audit trail yang sebelumnya tidak pernah menyimpan apa pun
    // (logging() hanya menghitung baris). Sekarang tiap akses dicatat: siapa,
    // kasus apa, kapan, agar bisa dideteksi/diinvestigasi.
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

    // F-03: poin masuk tunggal. Case 'authentication' memang tanpa token
    // (login lab), case lain wajib sudah login. Otorisasi per case ada di
    // masing-masing method, bukan hanya cek auth() seperti sebelumnya.
    public function run(Request $r, string $case)
    {
        if ($case === 'authentication') return $this->authenticate($r);
        abort_unless(auth()->check(), 401);
        return match ($case) {
            'report' => $this->report($r),
            'supplier' => $this->supplier($r),
            'request' => $this->requestDetail($r),
            'privilege' => $this->privilege($r),
            'upload' => $this->upload($r),
            'workflow' => $this->workflow($r),
            'material' => $this->material($r),
            'race' => $this->reserve($r),
            'logging' => $this->logging($r),
            'reset' => $this->reset(),
            default => abort(404),
        };
    }

    // F-01 (CRITICAL): sebelumnya `WHERE name LIKE '%{$search}%'` -> SQL injection.
    // Sekarang pakai query builder (parameter binding) + escape wildcard % dan _
    // + pembatasan panjang input (max:150) + whitelist kolom + audit akses.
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

    // F-03: sebelumnya role mana pun bisa mengubah catatan supplier.
    // Kini admin-only, plus null-check baris fixture (F-20) supaya tidak error 500.
    private function supplier(Request $r)
    {
        $this->requireRole(['admin']);
        $d = $r->validate(['content' => 'required|string|max:2000']);
        $row = $this->lab()->table('training_lab')->where('case_key', 'supplier')->orderBy('id')->first();
        abort_unless($row, 404);
        $this->lab()->table('training_lab')->where('id', $row->id)->update(['content' => $d['content'], 'updated_at' => now()]);
        $this->audit('supplier', 'training_supplier_updated', ['id' => $row->id]);
        return ['id' => $row->id, 'name' => $row->name, 'content' => $d['content']];
    }

    // F-04 (IDOR): sebelumnya bisa membaca request milik owner lain hanya
    // dengan menebak id. Kini requester hanya boleh melihat miliknya sendiri
    // (filter owner_id), admin tetap boleh lihat semua, dan memakai 404 bukan 403
    // supaya id tidak bisa di-enumerate.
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

    // F-05 (privilege escalation): sebelumnya user mana pun bisa menaikkan role
    // fixture ke 'admin' tanpa cek. Kini admin-only, nilai role di-whitelist,
    // baris dikunci saat transaksi, dan perubahan (old -> new) dicatat audit.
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

    // F-08 (upload): sebelumnya `file|max:10240` menerima file apa pun.
    // Kini: role warehouse saja, allowlist hanya PDF (mimes + extensions),
    // verifikasi magic byte '%PDF' (bukan hanya MIME dari client), kuota total
    // 50MB, dan nama file disanitasi sebelum disimpan.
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

    // F-06 (auth bypass): sebelumnya cukup cocokkan email -> sudah dianggap
    // login, password tidak pernah dicek. Kini password wajib dan diverifikasi
    // dengan Hash::check() terhadap password_hash di fixture; sukses/gagal
    // kini dicatat ke training_audits.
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

    // F-09 (approval bypass): sebelumnya role mana pun bisa approve berkali-kali
    // tanpa cek status/stok. Kini admin-only, transaksi + lock, status wajib
    // 'pending', stok tersedia dicek sebelum reservasi, dan hasilnya diaudit.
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

    // F-10: sebelumnya semua user bisa mengubah name/stock/reserved tanpa batas.
    // Kini role terbatas, hanya admin yang boleh mengubah nama, invariant
    // stock >= reserved divalidasi, baris dikunci, dan nilai lama dicatat audit.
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

    // F-07 (race/TOCTOU): sebelumnya cek stok -> usleep -> increment tanpa
    // transaksi, sehingga dua request paralel bisa membuat reserved > stock.
    // Kini semuanya dalam transaksi + lockForUpdate, sama seperti CismController::decide.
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

    // F-11: endpoint ini dulu hanya menghitung baris audit (tidak pernah menulis).
    // Sekarang benar-benar menyimpan event + aktor, dan aksesnya dibatasi admin.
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

    // F-11: reset fixture tidak lagi menghapus audit (audit harus append-only,
    // penghapusan hanya lewat prosedur terkontrol), dan tetap admin-only.
    public function reset()
    {
        abort_unless(auth()->user()->role === 'admin', 403);
        Storage::disk('local')->deleteDirectory('training-lab');
        $this->lab()->table('training_lab')->where('case_key', 'supplier')->update(['content' => 'Approved supplier dummy text']);
        $this->lab()->table('training_lab')->where('case_key', 'privilege')->update(['role' => 'requester']);
        $this->lab()->table('training_lab')->where('case_key', 'material')->update(['name' => 'Training Solvent', 'stock' => 20, 'reserved' => 0]);
        $this->lab()->table('training_lab')->where('case_key', 'workflow')->update(['stock' => 4, 'reserved' => 0, 'quantity' => 6, 'status' => 'pending']);
        $this->lab()->table('training_lab')->where('case_key', 'race')->update(['stock' => 10, 'reserved' => 0]);
        $this->audit('reset', 'training_fixtures_reset');
        return ['message' => 'Training records reset'];
    }
}
