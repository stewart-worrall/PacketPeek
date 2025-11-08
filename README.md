# PacketPeek

PacketPeek is an educational WiFi packet sniffer built for ESP32 microcontrollers. It works as a companion device to WiSpy, capturing and analyzing WiFi packets in real-time to demonstrate how unencrypted data can be intercepted over WiFi networks.

## What is PacketPeek?

PacketPeek is designed as a hands-on educational tool to teach network security concepts. When deployed on an ESP32, it:

- Connects to a WiSpy hotspot as a station (STA) device
- Captures WiFi packets in promiscuous mode from the network
- Displays packet information including MAC addresses, RSSI, channel, and packet types
- Detects and highlights passwords transmitted in unencrypted HTTP traffic
- Provides a real-time web interface to view captured packets
- Demonstrates how easily unencrypted WiFi traffic can be intercepted and analyzed

** IMPORTANT: This project is for educational purposes only. Use only in controlled environments with proper authorization. Never use this for malicious purposes.**

## How It Works

### Station Mode Connection
PacketPeek operates as a WiFi station (client) that automatically detects and connects to a WiSpy hotspot. It scans for available hotspots from a predefined list and connects to the first one it finds, allowing it to monitor traffic on that network.

### Promiscuous Mode Packet Capture
Once connected, PacketPeek enables promiscuous mode on the ESP32's WiFi interface. This allows it to capture all WiFi packets transmitted on the channel, not just packets intended for the ESP32 itself. This demonstrates how network traffic can be monitored by any device on the same network.

### Packet Analysis
PacketPeek analyzes captured packets to extract:
- **MAC Addresses**: Source and destination device MAC addresses
- **Packet Types**: Management frames (beacons, probe requests), data frames, etc.
- **SSID Information**: Network names from beacon frames
- **Signal Strength**: RSSI values indicating signal quality
- **Channel Information**: WiFi channel being monitored
- **Encryption Status**: Whether packets are encrypted or unencrypted
- **Payload Data**: Raw packet data and ASCII content for unencrypted packets

### Password Detection
PacketPeek includes pattern matching to detect passwords in unencrypted HTTP traffic. It looks for common password field patterns (password=, pwd=, pass=) and highlights when credentials are transmitted in plain text, demonstrating why HTTPS is essential for secure data transmission.

### Web Interface
PacketPeek provides a web-based interface accessible at the ESP32's IP address (typically 192.168.4.x). The interface allows users to:
- Start and stop packet capture
- View captured packets in real-time
- Filter packets (hide beacons, show only HTTP traffic)
- Change monitoring channel
- View statistics about captured packets
- Clear captured packet buffer

## Hardware Requirements

- **ESP32C3 Dev Module** (tested on this board)
- USB cable for programming and power
- Computer with Arduino IDE installed
- **WiSpy device** (companion hotspot device)

## Software Requirements

- Arduino IDE (version 1.8.x or 2.x)
- ESP32 board support package for Arduino IDE

## Installation & Setup

### 1. Install Arduino IDE

Download and install the Arduino IDE from [arduino.cc](https://www.arduino.cc/en/software).

### 2. Install ESP32 Board Support

1. Open Arduino IDE
2. Go to **File** → **Preferences**
3. In "Additional Board Manager URLs", add:
   ```
   https://raw.githubusercontent.com/espressif/arduino-esp32/gh-pages/package_esp32_index.json
   ```
4. Go to **Tools** → **Board** → **Boards Manager**
5. Search for "ESP32" and install the "esp32" package by Espressif Systems
6. Wait for installation to complete

### 3. Configure Board Settings

1. Connect your ESP32C3 to your computer via USB
2. In Arduino IDE, go to **Tools** → **Board** → **ESP32 Arduino** → **ESP32C3 Dev Module**
3. Configure the following settings:
   - **USB CDC On Boot**: **Enabled** (required for USB serial debugging)
   - **Port**: Select the COM port for your ESP32C3

### 4. Select Serial Port

1. Go to **Tools** → **Port**
2. Select the port corresponding to your ESP32C3 (usually shows as "USB Serial" or similar)

### 5. Upload the Code

1. Open `esp32-packet-sniffer.ino` in Arduino IDE
2. Click the **Upload** button (→ arrow icon) or press **Ctrl+U** (Windows/Linux) or **Cmd+U** (Mac)
3. Wait for compilation and upload to complete
4. You should see "Hard resetting via RTS pin..." when upload is successful

### 6. Monitor Serial Output

1. Open the Serial Monitor: **Tools** → **Serial Monitor** or press **Ctrl+Shift+M**
2. Set baud rate to **115200**
3. You should see output showing:
   - Hotspot scanning and detection
   - Connection status to WiSpy hotspot
   - Local IP address assignment
   - Promiscuous mode activation
   - Packet capture status
   - Detected passwords and web page requests

## Usage

1. **Set up WiSpy first**: Ensure a WiSpy device is running and creating a hotspot
2. **Power on PacketPeek**: Connect the ESP32 with PacketPeek code to power
3. **Wait for connection**: PacketPeek will automatically scan for and connect to the WiSpy hotspot
4. **Access the web interface**: Connect a device to the same WiSpy hotspot and navigate to PacketPeek's IP address (check Serial Monitor for the IP, typically 192.168.4.x)
5. **Start sniffing**: Click "Start Sniffing" in the web interface
6. **View packets**: Watch as packets are captured and displayed in real-time
7. **Test password interception**: Have another device submit a form with a password over HTTP on the WiSpy network to see it captured by PacketPeek

## Configuration

### Auto-Detection of Hotspots

PacketPeek automatically detects and connects to any of these hotspot names:
- FreeCafeWiFi
- Airport_WiFi_Free
- Hotel_Guest_Network
- Starbucks_WiFi
- McDonald's_Free_WiFi
- Library_Public_WiFi
- CoffeeShop_Guest
- Mall_Free_Internet
- University_Guest
- Restaurant_WiFi
- ESP32-Security-Demo
- Free_WiFi_Here
- Guest_Network
- Public_WiFi
- Campus_WiFi

### Channel Selection

PacketPeek automatically locks to the channel of the connected hotspot. You can manually change the channel through the web interface, but this may disconnect from the hotspot.

### Filtering Options

The web interface provides filters to:
- Hide beacon frames (reduces noise from WiFi advertisements)
- Show only port 80 traffic (focus on HTTP traffic)

## Troubleshooting

### USB Serial Not Working

- Ensure "USB CDC On Boot" is enabled in board settings
- Try a different USB cable (data-capable, not charge-only)
- Check device manager (Windows) or `lsusb` (Linux) to verify the device is recognized
- Install USB-to-Serial drivers if needed (CH340, CP2102, etc.)

### Upload Fails

- Hold the BOOT button while clicking Upload, then release after upload starts
- Try a lower upload speed (115200 or 460800)
- Ensure the correct port is selected
- Try a different USB port or cable
- Check that no other program is using the serial port

### Cannot Find WiSpy Hotspot

- Ensure WiSpy is powered on and running
- Check that WiSpy's hotspot name matches one in PacketPeek's detection list
- Verify WiSpy and PacketPeek are close to each other (within WiFi range)
- Check Serial Monitor for scan results and available networks
- Try restarting PacketPeek after WiSpy is confirmed running

### No Packets Captured

- Ensure PacketPeek is connected to the WiSpy hotspot (check Serial Monitor)
- Verify promiscuous mode is active (should show in Serial Monitor)
- Check that other devices are connected to the WiSpy hotspot and generating traffic
- Try clearing filters in the web interface
- Verify the channel is correct (should match the hotspot's channel)

### Password Detection Not Working

- Ensure traffic is unencrypted (HTTP, not HTTPS)
- Check that password patterns match (password=, pwd=, pass=)
- Verify packets are being captured (check packet count in web interface)
- Look for password detection messages in Serial Monitor

## Educational Use Cases

- **Network Security Courses**: Demonstrate packet interception and analysis
- **Cybersecurity Workshops**: Show how unencrypted WiFi traffic can be monitored
- **Ethical Hacking Training**: Hands-on experience with network monitoring tools
- **Security Awareness**: Visual demonstration of why encryption (HTTPS) is important
- **WiFi Protocol Education**: Learn about WiFi frame types, MAC addresses, and network protocols

## Relationship to WiSpy

PacketPeek is designed as a companion device to WiSpy:

- **WiSpy**: Creates a WiFi hotspot and serves fake login pages to demonstrate phishing and DNS hijacking
- **PacketPeek**: Connects to WiSpy's hotspot and sniffs packets to demonstrate network monitoring and data interception

Together, they provide a comprehensive demonstration of WiFi security vulnerabilities:
1. WiSpy demonstrates how attackers can create fake access points and redirect traffic
2. PacketPeek demonstrates how attackers can monitor and intercept unencrypted data on networks

## Security Notes

- This tool captures **unencrypted packets only** (encrypted packets cannot be decoded)
- All captured data is displayed for educational purposes
- Real-world applications should **always use HTTPS/TLS** to protect data in transit
- This project is intended for **educational purposes only**
- **Never use this on networks you don't own or without explicit permission**
- Promiscuous mode allows monitoring of all traffic on the same WiFi channel
- This demonstrates why WPA2 encryption alone is not sufficient - applications must also use HTTPS

## License

This project is provided as-is for educational purposes.

## Credits

This project was codesigned with [Cursor.ai](https://cursor.ai)

