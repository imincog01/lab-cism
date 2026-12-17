<?php

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Symfony\Component\HttpFoundation\Response;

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
