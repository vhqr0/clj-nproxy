(ns clj-nproxy.plugin.common
  "Common inbound/outbound impl."
  (:require [clojure.string :as str]
            [clj-bytes.struct :as st]
            [clj-java-socket.core :as socket]
            [clj-nproxy.server :as server])
  (:import [java.util.logging Logger Level]))

(set! clojure.core/*warn-on-reflection* true)

;;; socket

(defmethod server/mk-outbound :direct [_opts {:keys [host resolved-host port]} callback]
  (socket/mk-client {:host (or resolved-host host) :port port} callback))

(defmethod server/resolve :system [_opts host]
  (socket/get-host-addr host))

;;; block

(defmethod server/mk-outbound :block [{:keys [block-ms] :or {block-ms 3000}} _client callback]
  (when (pos? block-ms)
    (Thread/sleep ^long block-ms))
  (callback (st/mk-null-stream)))

;;; redirect

(defmethod server/mk-outbound :redirect [{:keys [outbound host port]} client callback]
  (let [client (-> client
                   (assoc :host host :port port)
                   (dissoc :resolved-host))]
    (server/mk-outbound outbound client callback)))

(defmethod server/edn->outbound-opts :redirect [opts]
  (update opts :outbound server/edn->outbound-opts))

;;; hosts

(defmethod server/mk-outbound :hosts [{:keys [outbound hosts]} {:keys [host resolved-host] :as client} callback]
  (let [resolved-host (when (nil? (:resolved-host client))
                        (when-let [addrs (get hosts (:host client))]
                          (if (string? addrs)
                            addrs
                            (rand-nth addrs))))
        client (cond-> client (some? resolved-host) (assoc :resolved-host resolved-host))]
    (server/mk-outbound outbound client callback)))

(defmethod server/edn->outbound-opts :hosts [opts]
  (update opts :outbound server/edn->outbound-opts))

;;; multi

(defmethod server/mk-inbound :multi [{:keys [inbounds]} callback]
  (let [inbounds (->> inbounds (mapv #(server/mk-inbound % callback)))]
    (st/mk-closeable
     #(run! st/safe-close inbounds))))

(defmethod server/edn->inbound-opts :multi [opts]
  (update opts :inbounds (partial mapv server/edn->inbound-opts)))

;;; rand dispatch

(defmethod server/mk-outbound :rand-dispatch [{:keys [outbounds]} client callback]
  (server/mk-outbound (rand-nth outbounds) client callback))

(defmethod server/edn->outbound-opts :rand-dispatch [opts]
  (update opts :outbounds (partial mapv server/edn->outbound-opts)))

;;; tag

(defn match-host-tag
  "Match host's tag in tags."
  [host tags]
  (when (not (str/blank? host))
    (if-let [tag (get tags host)]
      tag
      (when-let [host (second (str/split host #"\." 2))]
        (recur host tags)))))

(defn match-client-tag
  "Match client's tag."
  [client tags default-tag]
  (when (nil? (:tag client))
    (or
     (when (some? tags)
       (match-host-tag (:host client) tags))
     default-tag)))

(defmethod server/mk-inbound :tag [{:keys [inbound tags default-tag]} callback]
  (server/mk-inbound
   inbound
   (fn [client]
     (let [tag (match-client-tag client tags default-tag)]
       (callback (cond-> client (some? tag) (assoc :tag tag)))))))

(defmethod server/edn->inbound-opts :tag [opts]
  (update opts :inbound server/edn->inbound-opts))

(defmethod server/mk-outbound :tag-dispatch [{:keys [outbounds]} {:keys [tag] :as client} callback]
  (server/mk-outbound (get outbounds tag) client callback))

(defmethod server/edn->outbound-opts :tag-dispatch [opts]
  (update opts :outbounds update-vals server/edn->outbound-opts))

;;; thread

(defmethod server/edn->inbound-opts :thread [{:keys [inbounds]}]
  (->> (rest inbounds)
       (reduce #(assoc %2 :inbound %1) (first inbounds))
       server/edn->inbound-opts))

(defmethod server/edn->outbound-opts :thread [{:keys [outbounds]}]
  (->> (rest outbounds)
       (reduce #(assoc %2 :outbound %1) (first outbounds))
       server/edn->outbound-opts))

;;; log

(def logger (delay (Logger/getLogger "nproxy")))

(def log-keys [:host :port :tag])

(defn ->log
  [opts client]
  (select-keys client (get opts :log-keys log-keys)))

(defmethod server/mk-inbound :log [{:keys [inbound] :as opts} callback]
  (server/mk-inbound
   inbound
   (fn [client]
     (let [log (->log opts client)]
       (.log ^Logger (force logger) Level/INFO (str log)))
     (callback client))))

(defmethod server/edn->inbound-opts :log [opts]
  (update opts :inbound server/edn->inbound-opts))

;;; catch

(defmulti catch-error
  (fn [opts _client _error] (:catch-type opts)))

(defmethod catch-error :ignore [_opts _client _error])

(defmethod catch-error :throw [_opts _client error]
  (throw error))

(defmethod catch-error :log [opts client error]
  (let [log (-> (->log opts client) (assoc :error (str error)))]
    (.log ^Logger (force logger) Level/FINE (str log) ^Throwable error)))

(defmethod server/mk-inbound :catch [{:keys [inbound] :as opts} callback]
  (server/mk-inbound
   inbound
   (fn [client]
     (try
       (callback client)
       (catch Exception error
         (catch-error opts client error))))))

(defmethod server/mk-outbound :catch [{:keys [outbound] :as opts} client callback]
  (server/mk-outbound
   outbound client
   (fn [server]
     (try
       (callback server)
       (catch Exception error
         (catch-error opts client error))))))

(defmethod server/edn->inbound-opts :catch [opts]
  (update opts :inbound server/edn->inbound-opts))

(defmethod server/edn->outbound-opts :catch [opts]
  (update opts :outbound server/edn->outbound-opts))
