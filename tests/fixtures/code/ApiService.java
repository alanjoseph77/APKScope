package com.example.app.net;

/* loaded from: classes.dex */
public interface ApiService {
    @retrofit2.http.GET("v1/users/{id}")
    retrofit2.Call<com.example.app.model.User> getUser(@retrofit2.http.Path("id") long j, @retrofit2.http.Header("Authorization") java.lang.String str);

    @retrofit2.http.POST("v1/login")
    retrofit2.Call<com.example.app.model.Token> login(@retrofit2.http.Body com.example.app.model.Credentials credentials);

    @retrofit2.http.Headers({"X-Api-Key: 9f8e7d6c5b4a39281706f5e4d3c2b1a0", "Accept: application/json"})
    @retrofit2.http.GET("v1/products")
    retrofit2.Call<java.util.List<com.example.app.model.Product>> products(@retrofit2.http.Query("page") int i, @retrofit2.http.Query("api_key") java.lang.String str);

    @retrofit2.http.HTTP(hasBody = true, method = "DELETE", path = "v1/orders/{orderId}")
    retrofit2.Call<java.lang.Void> deleteOrder(@retrofit2.http.Path("orderId") java.lang.String str);
}
