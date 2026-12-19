(ns clj-java-http.core
  "HTTP client wrapper over JDK java.net.http."
  (:import [java.util Optional]
           [java.time Duration]
           [java.io InputStream]
           [java.net URI ProxySelector]
           [java.net.http
            HttpHeaders
            HttpClient HttpClient$Builder HttpClient$Version HttpClient$Redirect
            HttpRequest HttpRequest$Builder HttpRequest$BodyPublisher HttpRequest$BodyPublishers
            HttpResponse HttpResponse$BodyHandler HttpResponse$BodyHandlers]))

(set! clojure.core/*warn-on-reflection* true)

;;; http

(defn as-string
  ^String [s]
  (if (or (keyword? s) (symbol? s))
    (name s)
    (str s)))

(defn as-duration
  ^Duration [d]
  (if (instance? Duration d)
    d
    (Duration/ofMillis d)))

(defn as-uri
  ^URI [uri]
  (if (instance? URI uri)
    uri
    (URI/create uri)))

(def version-map
  {:http1.1 HttpClient$Version/HTTP_1_1
   :http2   HttpClient$Version/HTTP_2})

(defn as-version
  ^HttpClient$Version [v]
  (if (instance? HttpClient$Version v)
    v
    (get version-map v)))

(def redirect-map
  {:never  HttpClient$Redirect/NEVER
   :always HttpClient$Redirect/ALWAYS
   :normal HttpClient$Redirect/NORMAL})

(defn as-redirect
  ^HttpClient$Redirect [r]
  (if (instance? HttpClient$Redirect r)
    r
    (get redirect-map r)))

(def proxy-map
  {:no-proxy HttpClient$Builder/NO_PROXY})

(defn as-proxy
  ^ProxySelector [p]
  (if (instance? ProxySelector p)
    p
    (get proxy-map p)))

;;; body

(defn as-body-handler
  ^HttpResponse$BodyHandler [handler]
  (let [handler (or handler :discard)]
    (if (instance? HttpResponse$BodyHandler handler)
      handler
      (case handler
        :discard (HttpResponse$BodyHandlers/discarding)
        :byte-array (HttpResponse$BodyHandlers/ofByteArray)
        :string (HttpResponse$BodyHandlers/ofString)
        :input-stream (HttpResponse$BodyHandlers/ofInputStream)))))

(defprotocol BodyPublisherCoercions
  (^HttpRequest$BodyPublisher as-body-publisher [x]))

(extend-type HttpRequest$BodyPublisher
  BodyPublisherCoercions
  (as-body-publisher [b] b))

(extend-type nil
  BodyPublisherCoercions
  (as-body-publisher [_] (HttpRequest$BodyPublishers/noBody)))

(extend-type String
  BodyPublisherCoercions
  (as-body-publisher [s] (HttpRequest$BodyPublishers/ofString s)))

(extend-type byte/1
  BodyPublisherCoercions
  (as-body-publisher [b] (HttpRequest$BodyPublishers/ofByteArray b)))

(extend-type InputStream
  BodyPublisherCoercions
  (as-body-publisher [is] (HttpRequest$BodyPublishers/ofInputStream is)))

;;; headers

(defn headers-get
  ^String [^HttpHeaders headers key]
  (let [^Optional opt-val (.firstValue headers (as-string key))]
    (.orElse opt-val nil)))

(defn headers->map
  [^HttpHeaders headers]
  (->> (.map headers)
       (map
        (fn [[key vals]]
          (let [vals (if (= 1 (count vals))
                       (first vals)
                       (vec vals))]
            [key vals])))
       (into {})))

(defn flatten-headers-map
  [headers]
  (->> headers
       (mapcat
        (fn [[key vals]]
          (let [key (as-string key)]
            (->> (if (sequential? vals) vals [vals])
                 (map
                  (fn [val]
                    [key (as-string val)]))))))))

;;; client

(defn client-builder-apply-version
  ^HttpClient$Builder [^HttpClient$Builder builder {:keys [version]}]
  (cond-> builder
    (some? version) (.version (as-version version))))

(defn client-builder-apply-redirect
  ^HttpClient$Builder [^HttpClient$Builder builder {:keys [redirect]}]
  (cond-> builder
    (some? redirect) (.followRedirects (as-redirect redirect))))

(defn client-builder-apply-proxy
  ^HttpClient$Builder [^HttpClient$Builder builder {:keys [proxy]}]
  (cond-> builder
    (some? proxy) (.proxy (as-proxy proxy))))

(defn client-builder-apply-timeout
  ^HttpClient$Builder [^HttpClient$Builder builder {:keys [timeout client-timeout]}]
  (let [timeout (or client-timeout timeout)]
    (cond-> builder
      (some? timeout) (.connectTimeout (as-duration timeout)))))

(defn ->client
  ^HttpClient [opts]
  (-> (HttpClient/newBuilder)
      (client-builder-apply-version opts)
      (client-builder-apply-redirect opts)
      (client-builder-apply-proxy opts)
      (client-builder-apply-timeout opts)
      .build))

;;; request

(defn request-builder-apply-uri
  ^HttpRequest$Builder [^HttpRequest$Builder builder {:keys [uri]}]
  (.uri builder (as-uri uri)))

(defn request-builder-apply-method
  ^HttpRequest$Builder [^HttpRequest$Builder builder {:keys [method body] :or {method :get}}]
  (.method builder (as-string method) (as-body-publisher body)))

(defn request-builder-apply-headers
  ^HttpRequest$Builder [^HttpRequest$Builder builder {:keys [headers]}]
  (->> (flatten-headers-map headers)
       (reduce
        (fn [^HttpRequest$Builder builder [key val]]
          (.header builder key val))
        builder)))

(defn request-builder-apply-version
  ^HttpRequest$Builder [^HttpRequest$Builder builder {:keys [version]}]
  (cond-> builder
    (some? version) (.version (as-version version))))

(defn request-builder-apply-timeout
  ^HttpRequest$Builder [^HttpRequest$Builder builder {:keys [timeout http-timeout]}]
  (let [timeout (or http-timeout timeout)]
    (cond-> builder
      (some? timeout) (.timeout (as-duration timeout)))))

(defn ->request
  ^HttpRequest [opts]
  (-> (HttpRequest/newBuilder)
      (request-builder-apply-uri opts)
      (request-builder-apply-method opts)
      (request-builder-apply-headers opts)
      (request-builder-apply-version opts)
      (request-builder-apply-timeout opts)
      .build))

;;; response

(defn response->version
  ^HttpClient$Version [^HttpResponse response]
  (.version response))

(defn response->uri
  ^URI [^HttpResponse response]
  (.uri response))

(defn response->status
  ^long [^HttpResponse response]
  (.statusCode response))

(defn response->headers
  ^HttpHeaders [^HttpResponse response]
  (.headers response))

(defn response->body
  [^HttpResponse response]
  (.body response))

(defn response->map
  [^HttpResponse response]
  {:version (response->version response)
   :uri (response->uri response)
   :status (response->status response)
   :headers (response->headers response)
   :body (response->body response)})

(defn request
  (^HttpResponse [opts]
   (request (->client opts) opts))
  (^HttpResponse [^HttpClient client {:keys [as] :as opts}]
   (.send client (->request opts) (as-body-handler as))))
