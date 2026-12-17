<?php

/**
 * Konfigurasi CORS.
 *
 * F-20: file ini dibuat baru agar perilaku CORS eksplisit (dulu mengandalkan default).
 *  - allowed_origins diambil dari env CORS_ALLOWED_ORIGINS (default hanya origin
 *    frontend lokal 127.0.0.1:8081 / localhost:8081), BUKAN wildcard '*'.
 *  - supports_credentials => false: API memakai bearer token (Sanctum token), bukan
 *    cookie lintas-origin, jadi tidak perlu kredensial CORS.
 *  - hanya path api/* yang diizinkan.
 */
return [

    'paths' => ['api/*'],

    'allowed_methods' => ['*'],

    'allowed_origins' => array_values(array_filter(array_map(
        'trim',
        explode(',', env('CORS_ALLOWED_ORIGINS', 'http://127.0.0.1:8081,http://localhost:8081'))
    ))),

    'allowed_origins_patterns' => [],

    'allowed_headers' => ['*'],

    'exposed_headers' => [],

    'max_age' => 0,

    'supports_credentials' => false,

];
