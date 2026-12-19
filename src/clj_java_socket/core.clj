(ns clj-java-socket.core
  "Java tcp/ssl socket wrapper."
  (:require [clj-bytes.struct :as st])
  (:import [java.io InputStream OutputStream BufferedInputStream BufferedOutputStream]
           [java.net InetAddress InetSocketAddress Socket ServerSocket]
           [javax.net SocketFactory ServerSocketFactory]
           [javax.net.ssl SSLSession SSLSocket SSLServerSocket SSLSocketFactory SSLServerSocketFactory SSLParameters SNIHostName]))

(set! clojure.core/*warn-on-reflection* true)

(defn get-host-addr
  "Resolve host to address string."
  ^String [^String host]
  (.getHostAddress (InetAddress/getByName host)))

(defn socket->input-stream
  "Get socket input stream."
  ^InputStream [^Socket socket]
  (BufferedInputStream.
   (st/input-stream-with-close-fn
    (.getInputStream socket)
    #(.shutdownInput socket))))

(defn socket->output-stream
  "Get socket output stream."
  ^OutputStream [^Socket socket]
  (BufferedOutputStream.
   (st/output-stream-with-close-fn
    (.getOutputStream socket)
    #(.shutdownOutput socket))))

(defn socket->stream
  "Convert socket to stream."
  [^Socket socket]
  (let [^InetSocketAddress addr (.getRemoteSocketAddress socket)]
    {:tcp/socket socket
     :tcp/host (.getHostString addr)
     :tcp/port (.getPort addr)
     :input-stream (socket->input-stream socket)
     :output-stream (socket->output-stream socket)}))

(defn socket-callback
  "Convert socket to stream, then invoke callback fn."
  [^Socket socket callback]
  (with-open [socket socket]
    (callback (socket->stream socket))))

(defn start-server-socket
  "Start server socket."
  [^ServerSocket server callback]
  (with-open [server server]
    (loop []
      (let [socket (.accept server)]
        (Thread/startVirtualThread
         #(socket-callback socket callback)))
      (recur))))

(defn mk-socket
  "Make tcp socket."
  ^Socket [^String host ^long port]
  (let [^SocketFactory fac (SocketFactory/getDefault)]
    (.createSocket fac host port)))

(defn mk-ssl-socket
  "Make ssl socket."
  ^SSLSocket [^String host ^long port ssl-params]
  (let [^SSLSocketFactory fac (SSLSocketFactory/getDefault)
        ^SSLSocket socket (.createSocket fac host port)
        ^SSLParameters params (.getSSLParameters socket)
        {:keys [sni alpn]} ssl-params]
    (.setEndpointIdentificationAlgorithm params "HTTPS")
    (when (some? sni)
      (.setServerNames params (mapv #(SNIHostName. ^String %) sni)))
    (when (some? alpn)
      (.setApplicationProtocols params (into-array String alpn)))
    (.setSSLParameters socket params)
    socket))

(defn mk-client
  "Make tcp client, block until callback finished.
  callback: accept {:keys [input-stream output-stream]}"
  [opts callback]
  (let [{:keys [host port ssl? ssl-params]} opts
        ^Socket socket (if ssl?
                         (mk-ssl-socket host port ssl-params)
                         (mk-socket host port))]
    (socket-callback socket callback)))

(defn mk-server-socket
  "Make tcp server socket."
  ^ServerSocket [^String host ^long port]
  (let [^ServerSocketFactory fac (ServerSocketFactory/getDefault)]
    (.createServerSocket fac port 0 (InetAddress/getByName host))))

(defn mk-ssl-server-socket
  "Make ssl server socket."
  ^SSLServerSocket [^String host ^long port ssl-params]
  (let [^SSLServerSocketFactory fac (SSLServerSocketFactory/getDefault)
        ^SSLServerSocket server (.createServerSocket fac port 0 (InetAddress/getByName host))]
    (when-let [{:keys [client-auth? alpn]} ssl-params]
      (let [^SSLParameters params (.getSSLParameters server)]
        (when client-auth?
          (.setNeedClientAuth params true))
        (when (some? alpn)
          (.setApplicationProtocols params (into-array String alpn)))
        (.setSSLParameters server params)))
    server))

(defn mk-server
  "Make tcp server, return server socket.
  callback: accept {:keys [input-stream output-stream]}"
  [opts callback]
  (let [{:keys [host port ssl? ssl-params] :or {host "localhost"}} opts
        ^ServerSocket server (if ssl?
                               (mk-ssl-server-socket host port ssl-params)
                               (mk-server-socket host port))]
    (Thread/startVirtualThread
     #(start-server-socket server callback))
    server))

(defn ssl-socket->alpn
  "Get application protocol from ssl socket."
  ^String [^SSLSocket socket]
  (.getApplicationProtocol socket))

(defn ssl-socket->certs
  "Get peer certs from ssl socket."
  [^SSLSocket socket]
  (let [^SSLSession session (.getSession socket)]
    (.getPeerCertificates session)))
