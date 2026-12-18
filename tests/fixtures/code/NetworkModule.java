package com.example.app.net;

/* loaded from: classes.dex */
public final class NetworkModule {
    public static final java.lang.String BASE_URL = "https://api.example-shop.io/";
    private static final java.lang.String STAGING_HOST = "https://staging-api.example-shop.io";
    private static final java.lang.String AWS_KEY = "__AWS_KEY__";
    private static final java.lang.String STRIPE = "__STRIPE_KEY__";
    private static final java.lang.String clientSecret = "q8Vz3LmN0pRt7YxW2bKc5HfJ";

    public static ApiService create() {
        okhttp3.OkHttpClient client = new okhttp3.OkHttpClient.Builder().addInterceptor(new okhttp3.Interceptor() {
            public okhttp3.Response intercept(okhttp3.Interceptor.Chain chain) {
                return chain.proceed(chain.request().newBuilder().addHeader("Authorization", "Bearer " + TokenStore.get()).build());
            }
        }).build();
        return (ApiService) new retrofit2.Retrofit.Builder().baseUrl("https://api.example-shop.io/").client(client).build().create(ApiService.class);
    }

    public static void ping(okhttp3.OkHttpClient client, java.lang.String userId) {
        client.newCall(new okhttp3.Request.Builder().url(BASE_URL + "v2/ping/" + userId).post(okhttp3.RequestBody.create((okhttp3.MediaType) null, "")).build());
        client.newCall(new okhttp3.Request.Builder().url("http://legacy.example-shop.io/status").build());
        client.newCall(new okhttp3.Request.Builder().url(STAGING_HOST + "/debug/config").method("PATCH", null).addHeader("X-Api-Key", "k").build());
    }

    public static void volley(com.android.volley.RequestQueue queue, int id) {
        queue.add(new com.android.volley.toolbox.StringRequest(1, "https://api.example-shop.io/v1/feedback", null, null));
        queue.add(new com.android.volley.toolbox.JsonObjectRequest(com.android.volley.Request.Method.GET, BASE_URL + "v1/cart/" + id, null, null, null));
    }

    public static java.lang.String links() {
        return "http://schemas.android.com/apk/res/android https://www.example-shop.io/privacy";
    }
}
