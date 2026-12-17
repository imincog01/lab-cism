<?php

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Symfony\Component\HttpFoundation\Response;

class EnsureUserIsActive
{
    // F-12: middleware ini dibuat baru karena dulu `active` hanya dicek pada saat
    // login. Akun yang dinonaktifkan oleh admin masih bisa memakai token lamanya
    // selama token belum kedaluwarsa. Sekarang setiap request mengecek ulang,
    // menolak dengan 401, dan mencatat kejadian ke audit_logs.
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
