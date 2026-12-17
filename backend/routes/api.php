<?php

/**
 * API routes.
 *
 * PERUBAHAN REMEDIASI AUDIT (F-01 .. F-20):
 *  - F-19: seluruh endpoint Training Lab dibungkus `if (config('app.training_lab'))`.
 *          Sebelumnya 17 endpoint lab aktif di API produksi dan bisa dipanggil semua
 *          user terautentikasi, padahal dokumentasi bilang lab tidak ada. Sekarang
 *          di mode default (TRAINING_LAB_ENABLED=false) route-nya tidak terdaftar (404).
 *  - F-12: semua route terautentikasi diberi middleware `active` sehingga akun yang
 *          dinonaktifkan langsung ditolak (dulu cek active hanya saat login).
 *  - F-16: route mahal diberi throttle khusus (login, uploads, reports, training)
 *          untuk membatasi brute-force/DoS.
 */
use App\Http\Controllers\CismController;
use App\Http\Controllers\TrainingController;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;

// F-16: throttle per email+IP (5/mnt) supaya brute-force login dibatasi.
Route::post('/login', [CismController::class, 'login'])->middleware('throttle:login');

// F-19: endpoint login lab hanya muncul bila mode training aktif.
if (config('app.training_lab')) {
    Route::post('/sessions', fn (Request $r) => (new TrainingController)->run($r, 'authentication'))->middleware('throttle:training-auth');
}

// F-12: `active` = cek user masih aktif; F-16: `throttle:api` membatasi jumlah request per user/IP.
Route::middleware(['auth:sanctum', 'active', 'throttle:api'])->group(function () {
    Route::post('/logout', [CismController::class, 'logout']);
    Route::get('/profile', [CismController::class, 'profile']);
    Route::get('/dashboard', [CismController::class, 'dashboard']);
    Route::get('/requests', [CismController::class, 'requests']);
    Route::post('/requests', [CismController::class, 'requestMaterial']);
    Route::get('/requests/{id}', [CismController::class, 'detail']);
    Route::post('/requests/{id}/decision', [CismController::class, 'decide']);
    Route::post('/requests/{id}/issue', [CismController::class, 'issue']);
    Route::get('/{table}', [CismController::class, 'index'])->whereIn('table', ['materials', 'suppliers', 'material_requests', 'movements', 'documents', 'audit_logs', 'users']);
    Route::post('/{table}', [CismController::class, 'store'])->whereIn('table', ['materials', 'suppliers', 'users']);
    Route::put('/{table}/{id}', [CismController::class, 'update'])->whereIn('table', ['materials', 'suppliers', 'users']);
    Route::delete('/{table}/{id}', [CismController::class, 'destroy'])->whereIn('table', ['materials', 'suppliers', 'users']);
    Route::post('/movements', [CismController::class, 'movement']);
    Route::post('/documents', [CismController::class, 'upload'])->middleware('throttle:uploads');
    Route::get('/documents/{id}/download', [CismController::class, 'download']);
    Route::delete('/documents/{id}', [CismController::class, 'removeDocument']);
    // F-16: laporan berat (query besar + stream CSV) dibatasi 20 request/menit/user.
    Route::get('/reports/inventory', [CismController::class, 'report'])->middleware('throttle:reports');

    // F-19: seluruh route Training Lab hanya aktif bila TRAINING_LAB_ENABLED=true.
    if (config('app.training_lab')) {
        // F-16: rate limit khusus endpoint lab (30/menit) mencegah DoS lewat
        // endpoint yang sengaja berat/sengaja rentan.
        Route::middleware('throttle:training')->group(function () {
            Route::post('/reports/inventory/preview', fn (Request $r) => (new TrainingController)->run($r, 'report'));
            Route::post('/suppliers/notes', fn (Request $r) => (new TrainingController)->run($r, 'supplier'));
            Route::post('/requests/inspection', fn (Request $r) => (new TrainingController)->run($r, 'request'));
            Route::post('/users/access', fn (Request $r) => (new TrainingController)->run($r, 'privilege'));
            Route::post('/documents/check', fn (Request $r) => (new TrainingController)->run($r, 'upload'));
            Route::post('/requests/approval', fn (Request $r) => (new TrainingController)->run($r, 'workflow'));
            Route::post('/materials/update-stock', fn (Request $r) => (new TrainingController)->run($r, 'material'));
            Route::post('/inventory/reservations', fn (Request $r) => (new TrainingController)->run($r, 'race'));
            Route::post('/audit-logs/events', fn (Request $r) => (new TrainingController)->run($r, 'logging'));
            Route::post('/admin/fixtures/reset', fn (Request $r) => (new TrainingController)->run($r, 'reset'));
        });
    }
});
