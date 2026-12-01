package com.limbo.enigmax.runtime

import android.Manifest
import android.content.pm.PackageManager
import android.bluetooth.BluetoothManager
import android.nfc.NfcAdapter
import android.nfc.NdefMessage
import android.nfc.NdefRecord
import android.nfc.tech.Ndef
import android.hardware.usb.UsbManager
import android.hardware.usb.UsbConstants
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.app.PendingIntent
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.os.Handler
import android.os.Looper
import expo.modules.kotlin.Promise
import java.security.MessageDigest
import java.util.UUID
import java.nio.charset.StandardCharsets
import android.os.Build
import expo.modules.kotlin.modules.Module
import expo.modules.kotlin.modules.ModuleDefinition
import java.io.File

private const val USB_RECIP_DEVICE = 0
private const val USB_REQ_GET_DESCRIPTOR = 6
private const val USB_DT_DEVICE = 1
private const val USB_DT_CONFIG = 2

/**
 * Read-only Android posture provider.
 * It never invokes su, shells, scanners, package installers, or radio controls.
 */
class EnigmaRuntimeModule : Module() {
  override fun definition() = ModuleDefinition {
    Name("EnigmaRuntime")

    AsyncFunction("getRuntimeSnapshot") {
      val context = appContext.reactContext
        ?: throw IllegalStateException("Android application context is unavailable")
      val packageManager = context.packageManager

      val rootIndicators = listOf(
        "/system/bin/su",
        "/system/xbin/su",
        "/sbin/su",
        "/system_ext/bin/su",
        "/debug_ramdisk/su",
        "/data/adb/magisk",
        "/data/adb/ksu",
        "/data/adb/modules",
      )
      val detectedIndicators = rootIndicators.filter { path ->
        try {
          File(path).exists()
        } catch (_: SecurityException) {
          false
        }
      }

      fun permissionState(permission: String, minApi: Int): String {
        if (Build.VERSION.SDK_INT < minApi) return "NOT_REQUIRED"
        return if (context.checkSelfPermission(permission) == PackageManager.PERMISSION_GRANTED) {
          "GRANTED"
        } else {
          "NOT_GRANTED"
        }
      }

      mapOf(
        "schemaVersion" to 1,
        "bridgeVersion" to "1.6.0",
        "device" to mapOf(
          "manufacturer" to Build.MANUFACTURER,
          "model" to Build.MODEL,
          "androidRelease" to Build.VERSION.RELEASE,
          "androidApiLevel" to Build.VERSION.SDK_INT,
          "supportedAbis" to Build.SUPPORTED_ABIS.toList(),
        ),
        "root" to mapOf(
          "status" to if (detectedIndicators.isNotEmpty()) "POSSIBLE" else "NOT_DETECTED",
          "evidence" to detectedIndicators,
          "method" to "READ_ONLY_FILESYSTEM_INDICATORS",
          "caveat" to "Heuristic only. NOT_DETECTED does not prove the device is unrooted; POSSIBLE does not prove usable root access.",
        ),
        "hardware" to mapOf(
          "bluetoothLe" to packageManager.hasSystemFeature(PackageManager.FEATURE_BLUETOOTH_LE),
          "nfc" to packageManager.hasSystemFeature(PackageManager.FEATURE_NFC),
          "usbHost" to packageManager.hasSystemFeature(PackageManager.FEATURE_USB_HOST),
        ),
        "permissions" to mapOf(
          "bluetoothScan" to permissionState("android.permission.BLUETOOTH_SCAN", 31),
          "bluetoothConnect" to permissionState("android.permission.BLUETOOTH_CONNECT", 31),
          "legacyFineLocation" to if (Build.VERSION.SDK_INT in 23..30) {
            permissionState(Manifest.permission.ACCESS_FINE_LOCATION, 23)
          } else {
            "NOT_REQUIRED"
          },
        ),
      )
    }

    AsyncFunction("listUsbHostDevices") {
      val context = appContext.reactContext
        ?: throw IllegalStateException("Android application context is unavailable")
      val manager = context.getSystemService(UsbManager::class.java)
        ?: throw IllegalStateException("USB host service is unavailable")
      manager.deviceList.values.take(64).map { device ->
        mapOf(
          "deviceId" to device.deviceId,
          "vendorId" to device.vendorId,
          "productId" to device.productId,
          "deviceClass" to device.deviceClass,
          "deviceSubclass" to device.deviceSubclass,
          "protocol" to device.deviceProtocol,
          "interfaceCount" to device.interfaceCount,
          "interfaces" to (0 until device.interfaceCount).take(32).map { index ->
            val iface = device.getInterface(index)
            mapOf(
              "interfaceClass" to iface.interfaceClass,
              "interfaceSubclass" to iface.interfaceSubclass,
              "protocol" to iface.interfaceProtocol,
            )
          },
        )
      }
    }

    AsyncFunction("inspectUsbHostDevice") { deviceId: Int, promise: Promise ->
      val context = appContext.reactContext
      if (context == null) {
        promise.reject("E_CONTEXT", "Android application context is unavailable", null)
        return@AsyncFunction
      }
      val manager = context.getSystemService(UsbManager::class.java)
      if (manager == null) {
        promise.reject("E_USB_UNSUPPORTED", "USB Host service is unavailable", null)
        return@AsyncFunction
      }
      val device = manager.deviceList.values.firstOrNull { it.deviceId == deviceId }
      if (device == null) {
        promise.reject("E_USB_NOT_FOUND", "The selected USB device is no longer attached", null)
        return@AsyncFunction
      }
      val finishInspection = {
        val connection = manager.openDevice(device)
        if (connection == null) {
          promise.reject("E_USB_OPEN", "Android could not open the selected USB device", null)
        } else {
          try {
            fun readStandardDescriptor(type: Int, length: Int): ByteArray? {
              val buffer = ByteArray(length)
              val count = connection.controlTransfer(
                UsbConstants.USB_DIR_IN or UsbConstants.USB_TYPE_STANDARD or USB_RECIP_DEVICE,
                USB_REQ_GET_DESCRIPTOR,
                type shl 8,
                0,
                buffer,
                buffer.size,
                1200,
              )
              return if (count > 0) buffer.copyOf(count) else null
            }
            val deviceDescriptor = readStandardDescriptor(USB_DT_DEVICE, 18)
            val configDescriptor = readStandardDescriptor(USB_DT_CONFIG, 9)
            val allDescriptors = connection.rawDescriptors ?: byteArrayOf()
            val digest = MessageDigest.getInstance("SHA-256").digest(allDescriptors)
            promise.resolve(mapOf(
              "deviceId" to device.deviceId,
              "vendorId" to device.vendorId,
              "productId" to device.productId,
              "deviceDescriptorBytes" to (deviceDescriptor?.size ?: 0),
              "configurationDescriptorBytes" to (configDescriptor?.size ?: 0),
              "rawDescriptorBytes" to allDescriptors.size,
              "descriptorSha256" to digest.joinToString("") { byte -> "%02x".format(byte) },
              "readOnly" to true,
              "operations" to listOf("USB_STANDARD_GET_DESCRIPTOR_DEVICE", "USB_STANDARD_GET_DESCRIPTOR_CONFIGURATION"),
              "limitations" to "No vendor commands, HID reports, firmware writes, mass-storage writes or arbitrary control transfers are sent.",
            ))
          } catch (error: Exception) {
            promise.reject("E_USB_DESCRIPTOR", error.message ?: "USB descriptor read failed", error)
          } finally {
            try { connection.close() } catch (_: Exception) { }
          }
        }
      }
      if (manager.hasPermission(device)) {
        finishInspection()
      } else {
        val action = "${context.packageName}.ENIGMA_USB_PERMISSION_${UUID.randomUUID()}"
        val intent = Intent(action).setPackage(context.packageName)
        val pendingFlags = PendingIntent.FLAG_UPDATE_CURRENT or if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) PendingIntent.FLAG_MUTABLE else 0
        val permissionIntent = PendingIntent.getBroadcast(context, deviceId, intent, pendingFlags)
        val settled = java.util.concurrent.atomic.AtomicBoolean(false)
        val receiver = object : BroadcastReceiver() {
          override fun onReceive(receiveContext: Context?, received: Intent?) {
            if (received?.action != action || !settled.compareAndSet(false, true)) return
            try { context.unregisterReceiver(this) } catch (_: Exception) { }
            if (received.getBooleanExtra(UsbManager.EXTRA_PERMISSION_GRANTED, false)) finishInspection()
            else promise.reject("E_USB_PERMISSION", "USB permission was denied by the Android system dialog", null)
          }
        }
        try {
          if (Build.VERSION.SDK_INT >= 33) context.registerReceiver(receiver, IntentFilter(action), Context.RECEIVER_NOT_EXPORTED)
          else context.registerReceiver(receiver, IntentFilter(action))
          manager.requestPermission(device, permissionIntent)
          Handler(Looper.getMainLooper()).postDelayed({
            if (settled.compareAndSet(false, true)) {
              try { context.unregisterReceiver(receiver) } catch (_: Exception) { }
              promise.reject("E_USB_TIMEOUT", "USB permission was not decided within 30 seconds", null)
            }
          }, 30_000L)
        } catch (error: Exception) {
          try { context.unregisterReceiver(receiver) } catch (_: Exception) { }
          promise.reject("E_USB_PERMISSION_REQUEST", error.message ?: "Unable to request USB permission", error)
        }
      }
    }

    AsyncFunction("listBondedBluetoothDevices") {
      val context = appContext.reactContext
        ?: throw IllegalStateException("Android application context is unavailable")
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S &&
        context.checkSelfPermission(Manifest.permission.BLUETOOTH_CONNECT) != PackageManager.PERMISSION_GRANTED) {
        throw SecurityException("Bluetooth Connect permission is required to inspect paired-device metadata.")
      }
      val manager = context.getSystemService(BluetoothManager::class.java)
        ?: throw IllegalStateException("Bluetooth service is unavailable")
      val adapter = manager.adapter
        ?: throw IllegalStateException("Bluetooth adapter is unavailable")
      val salt = UUID.randomUUID().toString()
      adapter.bondedDevices.take(64).map { device ->
        val digest = MessageDigest.getInstance("SHA-256").digest((device.address + salt).toByteArray(StandardCharsets.UTF_8))
        mapOf(
          "deviceId" to digest.take(6).joinToString("") { byte -> "%02x".format(byte) },
          "type" to device.type,
          "bondState" to device.bondState,
        )
      }
    }

    AsyncFunction("scanNfcReadOnly") { durationSeconds: Int, promise: Promise ->
      val context = appContext.reactContext
      val activity = appContext.currentActivity
      if (context == null || activity == null) {
        promise.reject("E_CONTEXT", "An active Android Activity is required for NFC reader mode", null)
        return@AsyncFunction
      }
      if (context.packageManager.hasSystemFeature(PackageManager.FEATURE_NFC).not()) {
        promise.reject("E_NFC_UNSUPPORTED", "NFC hardware is not reported by Android", null)
        return@AsyncFunction
      }
      val adapter = NfcAdapter.getDefaultAdapter(context)
      if (adapter == null || !adapter.isEnabled) {
        promise.reject("E_NFC_DISABLED", "NFC adapter is unavailable or disabled", null)
        return@AsyncFunction
      }
      val safeDuration = durationSeconds.coerceIn(5, 15)
      val salt = UUID.randomUUID().toString()
      val settled = java.util.concurrent.atomic.AtomicBoolean(false)
      val handler = Handler(Looper.getMainLooper())
      val finish = { value: Map<String, Any?> ->
        if (settled.compareAndSet(false, true)) {
          try { adapter.disableReaderMode(activity) } catch (_: Exception) { }
          promise.resolve(value)
        }
      }
      val callback = NfcAdapter.ReaderCallback { tag ->
        if (!settled.get()) {
          val digest = MessageDigest.getInstance("SHA-256").digest((tag.id.joinToString("") { "%02x".format(it) } + salt).toByteArray(StandardCharsets.UTF_8))
          val ndef = try { Ndef.get(tag) } catch (_: Exception) { null }
          val records = try {
            ndef?.cachedNdefMessage?.records?.take(32)?.map { record ->
              mapOf(
                "tnf" to record.tnf,
                "type" to String(record.type, StandardCharsets.UTF_8).take(48),
                "payloadBytes" to record.payload.size,
              )
            } ?: emptyList()
          } catch (_: Exception) { emptyList() }
          val ndefInfo = if (ndef == null) null else mapOf(
            "maxSizeBytes" to ndef.maxSize,
            "writable" to ndef.isWritable,
            "records" to records,
          )
          finish(mapOf(
            "tagId" to digest.take(8).joinToString("") { byte -> "%02x".format(byte) },
            "technologies" to tag.techList.take(20),
            "ndef" to ndefInfo,
          ))
        }
      }
      try {
        val flags = NfcAdapter.FLAG_READER_NFC_A or NfcAdapter.FLAG_READER_NFC_B or
          NfcAdapter.FLAG_READER_NFC_F or NfcAdapter.FLAG_READER_NFC_V or
          NfcAdapter.FLAG_READER_NO_PLATFORM_SOUNDS
        adapter.enableReaderMode(activity, callback, flags, null)
        handler.postDelayed({
          if (settled.compareAndSet(false, true)) {
            try { adapter.disableReaderMode(activity) } catch (_: Exception) { }
            promise.resolve(null)
          }
        }, safeDuration * 1000L)
      } catch (error: SecurityException) {
        if (settled.compareAndSet(false, true)) promise.reject("E_NFC_PERMISSION", error.message ?: "NFC reader permission denied", error)
      } catch (error: Exception) {
        if (settled.compareAndSet(false, true)) promise.reject("E_NFC_SCAN", error.message ?: "NFC read-only scan failed", error)
      }
    }

    AsyncFunction("writeNfcText") { text: String, confirmation: String, durationSeconds: Int, promise: Promise ->
      val context = appContext.reactContext
      val activity = appContext.currentActivity
      if (context == null || activity == null) {
        promise.reject("E_CONTEXT", "An active Android Activity is required for NFC tag writing", null)
        return@AsyncFunction
      }
      if (confirmation != "WRITE TEXT TO MY OWN NFC TAG") {
        promise.reject("E_NFC_CONFIRMATION", "Exact confirmation is required to write a text record to your own NFC tag", null)
        return@AsyncFunction
      }
      if (text.isBlank() || text.length > 500 || text.any { it.isISOControl() && it != '\n' && it != '\t' }) {
        promise.reject("E_NFC_TEXT", "NFC text must contain 1–500 safe characters", null)
        return@AsyncFunction
      }
      if (!context.packageManager.hasSystemFeature(PackageManager.FEATURE_NFC)) {
        promise.reject("E_NFC_UNSUPPORTED", "NFC hardware is not reported by Android", null)
        return@AsyncFunction
      }
      val adapter = NfcAdapter.getDefaultAdapter(context)
      if (adapter == null || !adapter.isEnabled) {
        promise.reject("E_NFC_DISABLED", "NFC adapter is unavailable or disabled", null)
        return@AsyncFunction
      }
      val safeDuration = durationSeconds.coerceIn(5, 15)
      val settled = java.util.concurrent.atomic.AtomicBoolean(false)
      val tagHandlingStarted = java.util.concurrent.atomic.AtomicBoolean(false)
      val activeNdef = java.util.concurrent.atomic.AtomicReference<Ndef?>(null)
      val handler = Handler(Looper.getMainLooper())
      // NFC I/O may block. Always move connect/write/close onto a dedicated worker.
      val ioExecutor = java.util.concurrent.Executors.newSingleThreadExecutor()
      val finish: (String, String) -> Unit = { code, message ->
        if (settled.compareAndSet(false, true)) {
          // Closing from another thread cancels a blocked NFC I/O operation on timeout.
          try { activeNdef.getAndSet(null)?.close() } catch (_: Exception) { }
          ioExecutor.shutdownNow()
          handler.post {
            try { adapter.disableReaderMode(activity) } catch (_: Exception) { }
            if (code == "OK") {
              promise.resolve(mapOf(
                "status" to "WRITTEN",
                "recordType" to "NDEF_TEXT",
                "characters" to text.length,
                "messageBytes" to (message.toIntOrNull() ?: 0),
              ))
            } else {
              promise.reject(code, message, null)
            }
          }
        }
      }
      val callback = NfcAdapter.ReaderCallback { tag ->
        if (settled.get() || !tagHandlingStarted.compareAndSet(false, true)) return@ReaderCallback
        try {
          ioExecutor.execute {
            if (settled.get()) return@execute
            val ndef = Ndef.get(tag)
            if (ndef == null) {
              finish("E_NFC_NOT_NDEF", "Tag does not expose an NDEF interface; formatting is deliberately not attempted")
              return@execute
            }
            activeNdef.set(ndef)
            if (settled.get()) {
              if (activeNdef.compareAndSet(ndef, null)) try { ndef.close() } catch (_: Exception) { }
              return@execute
            }
            try {
              ndef.connect()
              if (settled.get()) return@execute
              if (!ndef.isWritable) {
                finish("E_NFC_READ_ONLY", "The selected NDEF tag is read-only")
              } else {
                val record = NdefRecord.createTextRecord("en", text)
                val message = NdefMessage(arrayOf(record))
                val messageSize = message.toByteArray().size
                if (messageSize > ndef.maxSize) {
                  finish("E_NFC_CAPACITY", "Text record does not fit the selected NDEF tag")
                } else {
                  ndef.writeNdefMessage(message)
                  finish("OK", messageSize.toString())
                }
              }
            } catch (error: Exception) {
              finish("E_NFC_WRITE", error.message ?: "NDEF text write failed")
            } finally {
              activeNdef.compareAndSet(ndef, null)
              try { ndef.close() } catch (_: Exception) { }
            }
          }
        } catch (error: java.util.concurrent.RejectedExecutionException) {
          finish("E_NFC_WRITE", "NFC worker is no longer available")
        }
      }
      try {
        val flags = NfcAdapter.FLAG_READER_NFC_A or NfcAdapter.FLAG_READER_NFC_B or NfcAdapter.FLAG_READER_NFC_F or NfcAdapter.FLAG_READER_NFC_V or NfcAdapter.FLAG_READER_NO_PLATFORM_SOUNDS
        adapter.enableReaderMode(activity, callback, flags, null)
        handler.postDelayed({ finish("E_NFC_TIMEOUT", "No NFC tag was presented within the selected window") }, safeDuration * 1000L)
      } catch (error: SecurityException) {
        finish("E_NFC_PERMISSION", error.message ?: "NFC reader permission denied")
      } catch (error: Exception) {
        finish("E_NFC_WRITE", error.message ?: "NFC text write could not start")
      }
    }

    AsyncFunction("scanBlePassive") { durationSeconds: Int, promise: Promise ->
      val context = appContext.reactContext
      if (context == null) {
        promise.reject("E_CONTEXT", "Android application context is unavailable", null)
        return@AsyncFunction
      }
      if (Build.VERSION.SDK_INT < Build.VERSION_CODES.LOLLIPOP) {
        promise.reject("E_BLE_UNSUPPORTED", "BLE scan requires Android 5.0 or newer", null)
        return@AsyncFunction
      }
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
        val scanGranted = context.checkSelfPermission(Manifest.permission.BLUETOOTH_SCAN) == PackageManager.PERMISSION_GRANTED
        val connectGranted = context.checkSelfPermission(Manifest.permission.BLUETOOTH_CONNECT) == PackageManager.PERMISSION_GRANTED
        if (!scanGranted || !connectGranted) {
          promise.reject("E_BLE_PERMISSION", "Bluetooth scan and connect permissions are required", null)
          return@AsyncFunction
        }
      } else if (context.checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) != PackageManager.PERMISSION_GRANTED) {
        promise.reject("E_BLE_PERMISSION", "Fine location permission is required by older Android BLE APIs", null)
        return@AsyncFunction
      }

      val manager = context.getSystemService(BluetoothManager::class.java)
      val adapter = manager?.adapter
      if (adapter == null || !adapter.isEnabled) {
        promise.reject("E_BLE_DISABLED", "Bluetooth adapter is unavailable or disabled", null)
        return@AsyncFunction
      }
      val scanner = adapter.bluetoothLeScanner
      if (scanner == null) {
        promise.reject("E_BLE_SCANNER", "BLE scanner is not available on this device", null)
        return@AsyncFunction
      }

      val safeDuration = durationSeconds.coerceIn(5, 15)
      val sessionSalt = UUID.randomUUID().toString()
      val observed = LinkedHashMap<String, Map<String, Any>>()
      val settled = java.util.concurrent.atomic.AtomicBoolean(false)
      val handler = Handler(Looper.getMainLooper())
      val callback = object : ScanCallback() {
        override fun onScanResult(callbackType: Int, result: ScanResult) {
          if (settled.get()) return
          val address = result.device?.address ?: return
          val digest = MessageDigest.getInstance("SHA-256").digest((address + sessionSalt).toByteArray())
          val deviceId = digest.take(6).joinToString("") { byte -> "%02x".format(byte) }
          val serviceUuids = result.scanRecord?.serviceUuids?.map { it.uuid.toString() }?.distinct()?.take(10) ?: emptyList()
          observed[deviceId] = mapOf("deviceId" to deviceId, "rssi" to result.rssi, "serviceUuids" to serviceUuids)
          while (observed.size > 60) observed.remove(observed.keys.first())
        }

        override fun onScanFailed(errorCode: Int) {
          if (settled.compareAndSet(false, true)) {
            try { scanner.stopScan(this) } catch (_: Exception) { }
            promise.reject("E_BLE_SCAN", "Android BLE scan failed with code $errorCode", null)
          }
        }
      }

      try {
        scanner.startScan(null, ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_POWER).build(), callback)
        handler.postDelayed({
          if (settled.compareAndSet(false, true)) {
            try { scanner.stopScan(callback) } catch (_: Exception) { }
            promise.resolve(observed.values.toList())
          }
        }, safeDuration * 1000L)
      } catch (error: SecurityException) {
        if (settled.compareAndSet(false, true)) promise.reject("E_BLE_PERMISSION", error.message ?: "Bluetooth permission denied", error)
      } catch (error: Exception) {
        if (settled.compareAndSet(false, true)) promise.reject("E_BLE_SCAN", error.message ?: "BLE scan failed", error)
      }
    }
  }
}
