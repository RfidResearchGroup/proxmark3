//-----------------------------------------------------------------------------
// Copyright (C) Proxmark3 contributors. See AUTHORS.md for details.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// See LICENSE.txt for the text of the license.
//-----------------------------------------------------------------------------
// Native CoreBluetooth transport for the Proxmark5 BWM.
//-----------------------------------------------------------------------------

#include "ble_macos.h"

#import <CoreBluetooth/CoreBluetooth.h>
#import <Foundation/Foundation.h>

#include <dispatch/dispatch.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

#include "ui.h"

enum {
    BLE_SCAN_SECONDS = 3,
    BLE_AUTODETECT_SCAN_SECONDS = 12,
    BLE_SCAN_STARTUP_SECONDS = 30,
    BLE_OPEN_SECONDS = 12,
    BLE_CACHED_CONNECT_SECONDS = 8,
    BLE_CLOSE_SECONDS = 1,
    BLE_RX_BUFFER_LIMIT = 256 * 1024,
    BLE_TX_BATCH = 32,
    BLE_MAX_VALUE = 512
};

static NSString *const bwm_service_uuid = @"AE86";

typedef enum {
    BLE_CACHE_IDLE,
    BLE_CACHE_CONNECTING,
    BLE_CACHE_CANCELING
} ble_cache_state_t;

// TCC asks the responsible app (usually the terminal) and aborts the client if that app cannot ask.
static void bluetooth_permission_hint(void) {
    static bool shown = false;
    if (@available(macOS 10.15, *)) {
        if (shown == false && CBManager.authorization == CBManagerAuthorizationNotDetermined) {
            shown = true;
            PrintAndLogEx(HINT, "Hint: macOS asks the app that started the client for Bluetooth access. If the client aborts now, start it from Terminal, iTerm2 or Ghostty");
        }
    }
}

static CBCentralManager *new_central(id<CBCentralManagerDelegate> delegate, dispatch_queue_t queue) {
    bluetooth_permission_hint();
    return [[CBCentralManager alloc] initWithDelegate:delegate
                                               queue:queue
                                             options:@{CBCentralManagerOptionShowPowerAlertKey: @NO}];
}

static bool advertisement_is_connectable(NSDictionary<NSString *, id> *advertisement) {
    NSNumber *connectable = advertisement[CBAdvertisementDataIsConnectable];
    return connectable == nil || connectable.boolValue;
}

static void cancel_socket_source(dispatch_source_t source, bool paused) {
    if (source) {
        dispatch_source_cancel(source);
        if (paused) {
            dispatch_resume(source);
        }
    }
}

API_AVAILABLE(macos(10.13))
@interface PM5BLEDiscovery : NSObject <CBCentralManagerDelegate>
- (NSArray<NSString *> *)scanWithStartupTimeout:(unsigned)seconds stopAtFirst:(BOOL)stopAtFirst;
@end

@implementation PM5BLEDiscovery {
    CBCentralManager *_central;
    dispatch_queue_t _queue;
    dispatch_semaphore_t _done;
    NSMutableSet<NSString *> *_identifiers;
    unsigned _scanSeconds;
    BOOL _stopAtFirst;
    BOOL _scanning;
    BOOL _finished;
}

- (NSArray<NSString *> *)scanWithStartupTimeout:(unsigned)seconds stopAtFirst:(BOOL)stopAtFirst {
    _stopAtFirst = stopAtFirst;
    _scanSeconds = stopAtFirst ? BLE_AUTODETECT_SCAN_SECONDS : BLE_SCAN_SECONDS;
    _queue = dispatch_queue_create("org.proxmark3.ble.scan", DISPATCH_QUEUE_SERIAL);
    _done = dispatch_semaphore_create(0);
    _identifiers = [NSMutableSet set];

    dispatch_time_t startupDeadline = dispatch_time(DISPATCH_TIME_NOW, seconds * NSEC_PER_SEC);
    dispatch_async(_queue, ^{
        self->_central = new_central(self, self->_queue);
        if (!self->_central) {
            [self finish];
        }
    });
    __weak PM5BLEDiscovery *weakSelf = self;
    dispatch_after(startupDeadline, _queue, ^{
        PM5BLEDiscovery *discovery = weakSelf;
        if (discovery && !discovery->_scanning) {
            [discovery finish];
        }
    });
    dispatch_time_t deadline = dispatch_time(startupDeadline, (_scanSeconds + 1) * NSEC_PER_SEC);
    if (dispatch_semaphore_wait(_done, deadline) != 0) {
        return nil;
    }
    return [_identifiers.allObjects sortedArrayUsingSelector:@selector(compare:)];
}

- (void)finish {
    if (_finished) {
        return;
    }
    _finished = YES;
    if (_central.isScanning) {
        [_central stopScan];
    }
    _central.delegate = nil;
    _central = nil;
    dispatch_semaphore_signal(_done);
}

- (void)centralManagerDidUpdateState:(CBCentralManager *)central {
    if (_finished) {
        return;
    }
    if (central.state == CBManagerStatePoweredOn) {
        if (!_scanning) {
            _scanning = YES;
            [central scanForPeripheralsWithServices:@[[CBUUID UUIDWithString:bwm_service_uuid]] options:nil];
            __weak PM5BLEDiscovery *weakSelf = self;
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, _scanSeconds * NSEC_PER_SEC), _queue, ^{
                [weakSelf finish];
            });
        }
    } else if (central.state != CBManagerStateUnknown && central.state != CBManagerStateResetting) {
        [self finish];
    }
}

- (void)centralManager:(CBCentralManager *)central
 didDiscoverPeripheral:(CBPeripheral *)peripheral
     advertisementData:(NSDictionary<NSString *, id> *)advertisementData
                  RSSI:(NSNumber *)RSSI {
    (void)central;
    (void)RSSI;
    if (!_finished && advertisement_is_connectable(advertisementData)) {
        [_identifiers addObject:peripheral.identifier.UUIDString];
        if (_stopAtFirst) {
            [self finish];
        }
    }
}
@end

API_AVAILABLE(macos(10.13))
@interface PM5BLEConnection : NSObject <CBCentralManagerDelegate, CBPeripheralDelegate>
- (instancetype)initWithTarget:(NSString *)target client:(int)client peer:(int)peer;
- (BOOL)openWithError:(NSString **)error;
- (void)close;
@end

@implementation PM5BLEConnection {
    dispatch_queue_t _queue;
    dispatch_semaphore_t _opened;
    dispatch_semaphore_t _stopped;
    NSString *_target;
    NSUUID *_identifier;
    NSString *_openError;
    BOOL _openSucceeded;
    int _client;

    // The delegate queue owns the peer socket and Bluetooth state.
    int _peer;
    dispatch_source_t _reader;
    dispatch_source_t _writer;
    BOOL _readerPaused;
    BOOL _writerPaused;
    unsigned _socketSources;
    BOOL _finished;

    CBCentralManager *_central;
    CBPeripheral *_peripheral;
    CBCharacteristic *_characteristic;
    CBUUID *_serviceUUID;
    CBUUID *_dataUUID;
    BOOL _started;
    ble_cache_state_t _cacheState;

    NSMutableData *_pending;
    NSUInteger _pendingOffset;
}

- (instancetype)initWithTarget:(NSString *)target client:(int)client peer:(int)peer {
    self = [super init];
    if (self) {
        _target = target;
        _identifier = [[NSUUID alloc] initWithUUIDString:target];
        _client = client;
        _peer = peer;
        _queue = dispatch_queue_create("org.proxmark3.ble",
                                      dispatch_queue_attr_make_with_autorelease_frequency(DISPATCH_QUEUE_SERIAL,
                                                                                         DISPATCH_AUTORELEASE_FREQUENCY_WORK_ITEM));
        _opened = dispatch_semaphore_create(0);
        _stopped = dispatch_semaphore_create(0);
        _pending = [NSMutableData data];
        _serviceUUID = [CBUUID UUIDWithString:bwm_service_uuid];
        _dataUUID = [CBUUID UUIDWithString:@"AE88"];
        _readerPaused = YES;
        _writerPaused = YES;
    }
    return self;
}

- (BOOL)openWithError:(NSString **)error {
    dispatch_async(_queue, ^{
        self->_central = new_central(self, self->_queue);
        if (!self->_central) {
            [self finish:@"could not initialize CoreBluetooth"];
        }
    });
    if (dispatch_semaphore_wait(_opened, dispatch_time(DISPATCH_TIME_NOW, BLE_OPEN_SECONDS * NSEC_PER_SEC)) != 0) {
        *error = @"timed out waiting for the BLE device or notification subscription";
        return NO;
    }
    *error = _openError;
    return _openSucceeded;
}

- (void)close {
    dispatch_async(_queue, ^{
        [self finish:nil];
    });
    if (dispatch_semaphore_wait(_stopped, dispatch_time(DISPATCH_TIME_NOW, BLE_CLOSE_SECONDS * NSEC_PER_SEC)) != 0) {
        dispatch_async(_queue, ^{
            if (self->_central) {
                [self releaseBluetooth];
            }
        });
    }
    close(_client);
}

- (void)closePeer {
    close(_peer);
    _peer = -1;
    if (!_central) {
        dispatch_semaphore_signal(_stopped);
    }
}

- (void)releaseBluetooth {
    _central.delegate = nil;
    _characteristic = nil;
    _peripheral = nil;
    _central = nil;
    if (_peer == -1) {
        dispatch_semaphore_signal(_stopped);
    }
}

- (dispatch_source_t)watch:(dispatch_source_type_t)type handler:(dispatch_block_t)handler {
    dispatch_source_t source = dispatch_source_create(type, (uintptr_t)_peer, 0, _queue);
    if (source) {
        _socketSources++;
        dispatch_source_set_event_handler(source, handler);
        dispatch_source_set_cancel_handler(source, ^{
            // Release the fd only after both sources stop monitoring it.
            if (--self->_socketSources == 0) {
                [self closePeer];
            }
        });
    }
    return source;
}

- (void)finish:(NSString *)error {
    if (_finished) {
        return;
    }
    _finished = YES;
    shutdown(_peer, SHUT_RDWR);
    if (_central.isScanning) {
        [_central stopScan];
    }
    _peripheral.delegate = nil;
    if (_central.state == CBManagerStatePoweredOn && _peripheral &&
            _peripheral.state != CBPeripheralStateDisconnected) {
        // Cancellation is asynchronous. Keep the delegate until disconnect completes.
        [_central cancelPeripheralConnection:_peripheral];
    } else {
        [self releaseBluetooth];
    }

    cancel_socket_source(_reader, _readerPaused);
    cancel_socket_source(_writer, _writerPaused);
    _reader = nil;
    _writer = nil;
    if (_socketSources == 0) {
        [self closePeer];
    }

    if (!_openSucceeded) {
        _openError = error;
        dispatch_semaphore_signal(_opened);
    } else if (error) {
        PrintAndLogEx(WARNING, "BLE: %s", error.UTF8String);
    }
}

- (void)flushNotifications {
    while (_pendingOffset < _pending.length) {
        const uint8_t *data = _pending.bytes;
        ssize_t sent = send(_peer, data + _pendingOffset, _pending.length - _pendingOffset, 0);
        if (sent > 0) {
            _pendingOffset += (NSUInteger)sent;
        } else if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (_writerPaused) {
                dispatch_resume(_writer);
                _writerPaused = NO;
            }
            return;
        } else if (sent == 0 || errno != EINTR) {
            [self finish:@"notification delivery failed"];
            return;
        }
    }
    _pending.length = 0;
    _pendingOffset = 0;
    if (!_writerPaused) {
        dispatch_suspend(_writer);
        _writerPaused = YES;
    }
}

- (void)sendWrites {
    uint8_t buffer[BLE_MAX_VALUE];
    NSUInteger maxWrite = [_peripheral maximumWriteValueLengthForType:CBCharacteristicWriteWithoutResponse];
    NSUInteger limit = MIN(maxWrite, sizeof(buffer));
    if (limit == 0) {
        [self finish:@"invalid BLE write size"];
        return;
    }
    for (unsigned writes = 0; writes < BLE_TX_BATCH; writes++) {
        if (!_peripheral.canSendWriteWithoutResponse) {
            dispatch_suspend(_reader);
            _readerPaused = YES;
            return;
        }
        ssize_t received = recv(_peer, buffer, limit, 0);
        if (received > 0) {
            NSData *data = [NSData dataWithBytes:buffer length:(NSUInteger)received];
            [_peripheral writeValue:data forCharacteristic:_characteristic type:CBCharacteristicWriteWithoutResponse];
        } else if (received == 0) {
            [self finish:nil];
            return;
        } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return;
        } else if (errno != EINTR) {
            [self finish:@"client socket read failed"];
            return;
        }
    }
}

- (void)startScan {
    // The complete local name can arrive in the separate scan response.
    [_central scanForPeripheralsWithServices:nil options:@{CBCentralManagerScanOptionAllowDuplicatesKey: @YES}];
}

- (void)startConnection {
    if (_identifier) {
        _peripheral = [_central retrievePeripheralsWithIdentifiers:@[_identifier]].firstObject;
    }
    if (!_peripheral) {
        [self startScan];
        return;
    }

    _cacheState = BLE_CACHE_CONNECTING;
    [_central connectPeripheral:_peripheral options:nil];
    // Allow for slow BWM advertising before falling back to a scan.
    __weak PM5BLEConnection *weakSelf = self;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, BLE_CACHED_CONNECT_SECONDS * NSEC_PER_SEC), _queue, ^{
        PM5BLEConnection *link = weakSelf;
        if (link && !link->_finished && link->_cacheState == BLE_CACHE_CONNECTING) {
            link->_cacheState = BLE_CACHE_CANCELING;
            [link->_central cancelPeripheralConnection:link->_peripheral];
        }
    });
}

- (void)centralManagerDidUpdateState:(CBCentralManager *)central {
    if (_finished) {
        return;
    }
    switch (central.state) {
        case CBManagerStatePoweredOn:
            if (!_started) {
                _started = YES;
                [self startConnection];
            }
            break;
        case CBManagerStateUnauthorized:
            [self finish:@"Bluetooth permission denied. Check System Settings > Privacy & Security > Bluetooth."];
            break;
        case CBManagerStateUnsupported:
            [self finish:@"Bluetooth LE is unavailable on this Mac"];
            break;
        case CBManagerStatePoweredOff:
            [self finish:@"Bluetooth is turned off"];
            break;
        case CBManagerStateResetting:
        case CBManagerStateUnknown:
            if (_started) {
                [self finish:@"Bluetooth became unavailable"];
            }
            break;
    }
}

- (void)centralManager:(CBCentralManager *)central
 didDiscoverPeripheral:(CBPeripheral *)peripheral
     advertisementData:(NSDictionary<NSString *, id> *)advertisementData
                  RSSI:(NSNumber *)RSSI {
    (void)RSSI;
    if (_finished || _peripheral || !advertisement_is_connectable(advertisementData)) {
        return;
    }

    NSString *advertised = advertisementData[CBAdvertisementDataLocalNameKey];
    BOOL match = _identifier ? [_identifier isEqual:peripheral.identifier] :
                 ([_target isEqualToString:advertised] || [_target isEqualToString:peripheral.name]);
    if (match) {
        _peripheral = peripheral;
        [central stopScan];
        [central connectPeripheral:peripheral options:nil];
    }
}

- (void)centralManager:(CBCentralManager *)central didConnectPeripheral:(CBPeripheral *)peripheral {
    if (peripheral != _peripheral) {
        return;
    }
    if (_finished || _cacheState == BLE_CACHE_CANCELING) {
        [central cancelPeripheralConnection:peripheral];
        return;
    }
    _cacheState = BLE_CACHE_IDLE;
    peripheral.delegate = self;
    [peripheral discoverServices:@[_serviceUUID]];
}

- (void)connectionEnded:(CBPeripheral *)peripheral error:(NSError *)error {
    if (peripheral != _peripheral) {
        return;
    }
    if (_finished) {
        [self releaseBluetooth];
    } else if (_cacheState != BLE_CACHE_IDLE) {
        _peripheral = nil;
        _cacheState = BLE_CACHE_IDLE;
        [self startScan];
    } else {
        [self finish:error.localizedDescription ?: @"device disconnected"];
    }
}

- (void)centralManager:(CBCentralManager *)central
    didFailToConnectPeripheral:(CBPeripheral *)peripheral
    error:(NSError *)error {
    (void)central;
    [self connectionEnded:peripheral error:error];
}

- (void)centralManager:(CBCentralManager *)central
    didDisconnectPeripheral:(CBPeripheral *)peripheral
    error:(NSError *)error {
    (void)central;
    [self connectionEnded:peripheral error:error];
}

- (void)peripheral:(CBPeripheral *)peripheral didDiscoverServices:(NSError *)error {
    if (_finished) {
        return;
    }
    if (error) {
        [self finish:error.localizedDescription];
        return;
    }
    for (CBService *service in peripheral.services) {
        if ([service.UUID isEqual:_serviceUUID]) {
            [peripheral discoverCharacteristics:@[_dataUUID] forService:service];
            return;
        }
    }
    [self finish:@"BWM service AE86 was not found"];
}

- (void)peripheral:(CBPeripheral *)peripheral
    didDiscoverCharacteristicsForService:(CBService *)service
    error:(NSError *)error {
    if (_finished) {
        return;
    }
    if (error) {
        [self finish:error.localizedDescription];
        return;
    }
    for (CBCharacteristic *characteristic in service.characteristics) {
        if ([characteristic.UUID isEqual:_dataUUID] &&
                (characteristic.properties & CBCharacteristicPropertyWriteWithoutResponse) &&
                (characteristic.properties & (CBCharacteristicPropertyNotify | CBCharacteristicPropertyIndicate))) {
            _characteristic = characteristic;
            [peripheral setNotifyValue:YES forCharacteristic:characteristic];
            return;
        }
    }
    [self finish:@"BWM characteristic AE88 does not support notifications and writes without response"];
}

- (void)peripheral:(CBPeripheral *)peripheral
    didUpdateNotificationStateForCharacteristic:(CBCharacteristic *)characteristic
    error:(NSError *)error {
    if (_finished || characteristic != _characteristic) {
        return;
    }
    if (error || !characteristic.isNotifying) {
        NSString *message = _openSucceeded ? @"BWM notifications stopped" : @"could not subscribe to BWM notifications";
        [self finish:error.localizedDescription ?: message];
        return;
    }
    if (_openSucceeded) {
        return;
    }

    __weak PM5BLEConnection *weakSelf = self;
    _reader = [self watch:DISPATCH_SOURCE_TYPE_READ handler:^{ [weakSelf sendWrites]; }];
    _writer = [self watch:DISPATCH_SOURCE_TYPE_WRITE handler:^{ [weakSelf flushNotifications]; }];
    if (!_reader || !_writer) {
        [self finish:@"could not start socket monitoring"];
        return;
    }
    if (peripheral.canSendWriteWithoutResponse) {
        dispatch_resume(_reader);
        _readerPaused = NO;
    }
    [self flushNotifications];
    if (_finished) {
        return;
    }
    _openSucceeded = YES;
    dispatch_semaphore_signal(_opened);
}

- (void)peripheralIsReadyToSendWriteWithoutResponse:(CBPeripheral *)peripheral {
    (void)peripheral;
    if (!_finished && _reader && _readerPaused) {
        dispatch_resume(_reader);
        _readerPaused = NO;
    }
}

- (void)peripheral:(CBPeripheral *)peripheral
    didUpdateValueForCharacteristic:(CBCharacteristic *)characteristic
    error:(NSError *)error {
    (void)peripheral;
    if (_finished || characteristic != _characteristic) {
        return;
    }
    if (error) {
        [self finish:error.localizedDescription];
        return;
    }

    NSData *value = characteristic.value;
    if (value.length == 0) {
        return;
    }
    if (value.length > BLE_RX_BUFFER_LIMIT - (_pending.length - _pendingOffset)) {
        [self finish:@"notification buffer filled before the client could read it"];
        return;
    }
    if (value.length > BLE_RX_BUFFER_LIMIT - _pending.length) {
        [_pending replaceBytesInRange:NSMakeRange(0, _pendingOffset) withBytes:NULL length:0];
        _pendingOffset = 0;
    }
    [_pending appendData:value];
    if (_writer) {
        [self flushNotifications];
    }
}
@end

static bool configure_socket(int fd) {
    int enabled = 1;
    return fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 &&
           fcntl(fd, F_SETFL, O_NONBLOCK) == 0 &&
           setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &enabled, sizeof(enabled)) == 0;
}

size_t ble_macos_discover(char (*identifiers)[BLE_MACOS_UUID_SIZE], size_t limit, bool authorized_only) {
    if (!identifiers || !limit) {
        return 0;
    }
    if (authorized_only) {
        if (@available(macOS 10.15, *)) {
            if (CBManager.authorization != CBManagerAuthorizationAllowedAlways) {
                return 0;
            }
        } else {
            return 0;
        }
    }
    if (@available(macOS 10.13, *)) {
        @autoreleasepool {
            unsigned startupTimeout = authorized_only ? BLE_SCAN_SECONDS : BLE_SCAN_STARTUP_SECONDS;
            BOOL stopAtFirst = authorized_only && limit == 1;
            NSArray<NSString *> *results = [[PM5BLEDiscovery new] scanWithStartupTimeout:startupTimeout stopAtFirst:stopAtFirst];
            size_t count = MIN(results.count, limit);
            for (size_t i = 0; i < count; i++) {
                strlcpy(identifiers[i], results[i].UTF8String, BLE_MACOS_UUID_SIZE);
            }
            return count;
        }
    }
    return 0;
}

ble_macos_t *ble_macos_open(const char *target, int *fd, bool silent) {
    *fd = -1;
    if (@available(macOS 10.13, *)) {
        @autoreleasepool {
            NSString *name = target ? [NSString stringWithUTF8String:target] : nil;
            if (name.length == 0) {
                if (!silent) {
                    PrintAndLogEx(ERR, "BLE: specify an advertised name or a CoreBluetooth UUID");
                }
                return NULL;
            }
            int sockets[2];
            if (socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) != 0) {
                if (!silent) {
                    PrintAndLogEx(ERR, "BLE: could not create socket pair (%s)", strerror(errno));
                }
                return NULL;
            }
            if (sockets[0] >= FD_SETSIZE || !configure_socket(sockets[0]) || !configure_socket(sockets[1])) {
                if (!silent) {
                    PrintAndLogEx(ERR, "BLE: could not configure socket pair");
                }
                close(sockets[0]);
                close(sockets[1]);
                return NULL;
            }

            PM5BLEConnection *link = [[PM5BLEConnection alloc] initWithTarget:name
                                                                     client:sockets[0]
                                                                       peer:sockets[1]];
            if (!link) {
                close(sockets[0]);
                close(sockets[1]);
                if (!silent) {
                    PrintAndLogEx(ERR, "BLE: could not allocate a connection");
                }
                return NULL;
            }
            NSString *error = nil;
            if (![link openWithError:&error]) {
                if (!silent) {
                    PrintAndLogEx(ERR, "BLE: could not open %s (%s)", target, (error ?: @"connection failed").UTF8String);
                }
                [link close];
                return NULL;
            }
            *fd = sockets[0];
            return (__bridge_retained void *)link;
        }
    }
    if (!silent) {
        PrintAndLogEx(ERR, "BLE: native support requires macOS 10.13 or newer");
    }
    return NULL;
}

void ble_macos_close(ble_macos_t *conn) {
    if (!conn) {
        return;
    }
    if (@available(macOS 10.13, *)) {
        @autoreleasepool {
            PM5BLEConnection *link = (__bridge_transfer PM5BLEConnection *)(void *)conn;
            [link close];
        }
    }
}
