<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Storage;
use Illuminate\Validation\Rule;

class TrainingController extends Controller
{
    private function lab()
    {
        return DB::connection('training');
    }

    private function requireRole(array $roles): void
    {
        abort_unless(in_array(auth()->user()->role, $roles, true), 403);
    }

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
