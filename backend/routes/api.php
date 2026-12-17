<?php

use App\Http\Controllers\CismController;
use App\Http\Controllers\TrainingController;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;

Route::post('/login', [CismController::class, 'login'])->middleware('throttle:login');

if (config('app.training_lab')) {
    Route::post('/sessions', fn (Request $r) => (new TrainingController)->run($r, 'authentication'))->middleware('throttle:training-auth');
}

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
    Route::get('/reports/inventory', [CismController::class, 'report'])->middleware('throttle:reports');

    if (config('app.training_lab')) {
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
