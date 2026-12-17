<?php

namespace App\Providers;

use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\ServiceProvider;

class AppServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        //
    }

    public function boot(): void
    {
        // F-16: rate limiting. Dulu hanya /login dan /sessions yang di-throttle
        // (20/menit) tanpa batas per akun, sehingga brute-force lewat banyak IP
        // tetap memungkinkan dan endpoint berat tidak dibatasi sama sekali.
        // login: 5 percobaan per email+IP (lockout lembut) + 20 per IP (mencegah
        // email berbeda-beda menyedot kuota orang lain).
        RateLimiter::for('login', function (Request $request) {
            $email = strtolower((string) $request->input('email'));
            return [
                Limit::perMinute(5)->by($email.'|'.$request->ip()),
                Limit::perMinute(20)->by($request->ip()),
            ];
        });

        // training-auth: sama seperti login (endpoint login lab rentan brute-force).
        RateLimiter::for('training-auth', function (Request $request) {
            $email = strtolower((string) $request->input('email'));
            return [
                Limit::perMinute(5)->by($email.'|'.$request->ip()),
                Limit::perMinute(20)->by($request->ip()),
            ];
        });

        // api: batas dasar per user (atau per IP bila belum login) mencegah
        // enumeration/DoS pada seluruh endpoint API.
        RateLimiter::for('api', function (Request $request) {
            return Limit::perMinute(120)->by($request->user()?->id ?: $request->ip());
        });

        // reports: query laporan mahal + stream CSV, dibatasi agar tidak dipakai DoS.
        RateLimiter::for('reports', function (Request $request) {
            return Limit::perMinute(20)->by($request->user()?->id ?: $request->ip());
        });

        // uploads: mencegah spam upload / pengisian disk massal (allowlist PDF + cek
        // magic byte ada di CismController::upload).
        RateLimiter::for('uploads', function (Request $request) {
            return Limit::perMinute(10)->by($request->user()?->id ?: $request->ip());
        });

        // training: endpoint lab sengaja rentan, jadi dibatasi 30/menit/user
        // agar pelatihan tidak bisa disalahkan untuk DoS.
        RateLimiter::for('training', function (Request $request) {
            return Limit::perMinute(30)->by($request->user()?->id ?: $request->ip());
        });
    }
}
