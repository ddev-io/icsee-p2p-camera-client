# xmplayer

Desktop viewer for an iCSee / XMEye-family camera. Choose **Local IP**, **Cloud ID** or an **iCSee / XM account**.

The Python client supports direct LAN viewing without an internet connection in Local IP mode. Account and Cloud ID connections use the manufacturer's cloud services. No FunSDK/NetSDK runtime or VMS is required.

## Features

- Live **SD / HD** video, lens selection, stream statistics, fullscreen and PNG screenshots.
- Camera recordings with pause, seeking, adjustable playback speed and queued MP4 downloads.
- PTZ controls and camera Wi-Fi network selection, where supported by the device.
- G.711 A-law audio playback on Windows.
- Cloud event messages and images when signed in to an app account, with saving of original images.
- Connection progress, automatic recovery from interrupted video and diagnostic commands.

One camera is selected at a time. Feature availability depends on the camera, firmware and access permissions.

## Platforms and requirements

| Platform | Current status |
| --- | --- |
| Windows | Live video has been verified. Audio uses Windows WinMM. |
| Linux | Python transport and Tkinter GUI are intended to be portable, but have not been verified here. Audio playback is unavailable. |
| macOS | Same portability status as Linux; audio playback is unavailable. |

Requirements: **Python 3.11+**, Tkinter and the packages in `requirements.txt`. Some Python distributions install Tkinter separately. Window behavior and scrolling may need adjustments on untested platforms.

PyAV handles live video, archive playback and MP4 export in the Python process. Use a PyAV build with HEVC and H.264 decoding, MP4 muxing and AAC encoding support. The standard PyAV wheels include the media libraries.

## Install and run

From the project folder, create a virtual environment and install the Python dependencies.

**Windows:**

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python run_gui.py
```

**Linux / macOS** (not yet verified):

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python run_gui.py
```

The Windows `.cmd` helpers use Python from `PATH`. When using the virtual environment above, launch it with `.venv\Scripts\python` as shown instead.

## Connect a camera

At first launch, choose a connection method:

| Method | Credentials | Camera selection |
| --- | --- | --- |
| **iCSee / XM account** | Username/email and password used in the mobile app | Retrieves the first camera on the account |
| **Cloud ID** | Camera Cloud ID, camera username and camera password | Uses the specified camera without signing in to an app account |
| **Local IP** | Private IP address, camera username and camera password | Connects directly to the selected address on channel 1 |

The camera password is separate from the app account password and the Wi-Fi password. An empty camera password is supported if that is how the device is configured. Cloud ID password login and live video have been verified on the target camera; compatibility with every XMEye-family model is not established.

Click **Start live view** or the play icon to connect. The progress bar shows the current connection step. To change the method, credentials or camera, click the stop icon, wait for playback to stop, then open the gear menu and choose **Connection...**.

All three modes use `desktop_monitor.json`. Account sign-in uses `account` and `account_password`. Cloud ID uses `cloud_id`, `device_username` and `device_password`. Local IP stores its own `local_ip`, `local_username` and `local_password`. Switching modes preserves the other credentials. Passwords are stored in plain text. Keep this file private and out of Git. Configure the connection again when moving to another computer because session caches are machine-bound.

### Local IP

Open **Settings → Connection → Local IP**. The client looks for XM cameras on the local IPv4 network for about 2.5 seconds. Select a camera from the list to fill in its address and ports. Choosing a different address or port clears the password field. Check the details, enter the camera credentials and click **Continue** to save. Click **Play** to connect. The header shows the active video protocol once video starts.

Use **Find cameras** to repeat the search. Discovery uses a local UDP broadcast on port 34569 without sending credentials or signing in. If the camera does not respond, enter its address manually. Broadcasts may be blocked by a firewall, guest Wi-Fi isolation or a router between networks. Use this mode on a trusted network. The XM RTSP URL carries the camera credentials over the network without TLS.

- **Auto** tries DVRIP over TCP (default port 34567). If the service is unreachable or no video is decoded, it tries RTSP over TCP (default port 554). An explicit DVRIP login rejection stops Auto. The client never switches to a cloud connection.
- **DVRIP** requests a second socket for media using the authenticated control session. **RTSP** uses the XM stream URL directly. Select RTSP if your camera uses separate RTSP credentials.
- **SD** selects the substream and **HD** selects the main stream. Local playback supports H.264, H.265 and G.711 A-law audio. The PTZ controls require a working DVRIP session even with RTSP video.
- **Archive** reads the camera's recording list by day. Use Timeline to play intervals or Files to download individual recordings as MP4.
- **Settings → Camera Wi-Fi** reads the current network and asks the camera to scan for nearby networks. DVRIP sends these settings, including the Wi-Fi password, without encryption. After a network change, check the camera's IP address and update **Settings → Connection → Local IP** if needed. The client never retries a Wi-Fi write automatically.
- Both features require DVRIP access and camera permissions, even when live video uses RTSP. Support depends on the camera firmware. **Events** requires an app account. Local IP diagnostics skip external network requests.

Protocol reference: [iCSee Local Control](https://github.com/voidnullvalue/Icsee-android/blob/main/PROTOCOL_NOTES.md).

### Cloud connections

Cloud ID mode supports live video, recording operations and camera Wi-Fi settings. **Events** requires an app account and is disabled in Cloud ID mode. A rejected camera username/password stops the connection attempt without repeated password retries.

## Video and controls

- **Live**, **Archive** and **Events** share one player. Open a sidebar to browse while watching. Selecting **Live** during a recording switches back to the live stream.
- Hover over a toolbar icon to see its action. Hover over the status in the top right for connection details.
- **SD** selects the camera's `Extra1` sub-stream; **HD** selects its `Main` stream. These names select camera streams, not fixed resolutions: size, frame rate and bitrate depend on the device settings.
- The GUI decodes each stream at its **source resolution**, including HD. It scales the image only to fit the window, preserving aspect ratio. PNG screenshots use the selected layout before window scaling.
- Open the **layout** button beside the screenshot control to choose **Original frame**, **Side by side**, **Top lens** or **Bottom lens**. The lens options show one half of a vertically stacked camera image. Switching views also works while paused. Screenshots follow the selected view. Downloads keep the entire source frame.
- Press **F3** or use **Settings → Stream statistics** to show the source resolution, codec, decoded frames per second, compressed video rate and average decoder time per frame. Click the overlay to hide it. Rates cover the last two seconds of decoder activity and vary with archive speed. Decode time excludes network and display latency.
- Double-click the video, press **F11** or use the fullscreen icon to expand the player. Move the pointer to the bottom edge to reveal the controls. Press **Esc** to restore the window and sidebar.
- On supported cameras, hold an arrow key in **Live** or hold a direction in the **PTZ** panel (crosshair icon). Release to stop. Moving the pointer off a held button or switching away from the window also stops movement.
- Live view displays the latest decoded frame, skipping older frames when rendering falls behind. Archive playback uses the recorded frame rate when available.
- **Camera Wi-Fi** in the gear menu scans networks visible to the camera. Select an SSID from the list and enter its Wi-Fi password. Applying settings stops playback and can disconnect the camera. Successful joining of a new network still needs verification on the target camera.

Cloud playback uses **H.265/HEVC**. Local IP also supports H.264. There is no built-in RTSP/HTTP restreaming server or multi-camera grid.

## Browse and save recordings

Open **Archive** for today's recordings. Use the date arrows to step through days, or click the date to choose a recent day. Times refer to the camera's clock.

**Timeline** is the default view. The bottom ruler shows available video in green, gaps in dark gray and the playback position in amber. Click or drag on the ruler to play at that time, or enter **HH:MM:SS** and press **Go**. Click an hour label to zoom to that hour. **All day** restores the 24-hour view.

Files from the same channel that overlap, touch or have a gap of at most one second form one interval. The tolerance accounts for whole-second timestamps. An interval row shows the time range and number of files. When zoomed, it summarizes the files intersecting that hour. Playback and seeking can cross hour and file boundaries within the interval. A longer gap or the end of the selected day ends playback. The client can request the next file up to 15 seconds before the boundary. A slow camera or network may still cause a short pause.

**Files** lists the original recordings. Select a row to play only that file. Hover for its name, size and time range. Click an hour to filter the file list.

- Use **Pause** or **Space** to pause and resume the recording and its audio. Moving to a different position while paused shows a still frame and keeps playback paused.
- Use the **1×** button next to Pause to select **0.5×**, **1×**, **2×**, **4×** or **8×**. Audio plays at 1× only. Speed applies to archive playback for the current app session, including after seeking. The camera, network and decoder can limit the speed achieved.
- Click anywhere on the bar or drag the handle and release it. **Left** and **Right** move five seconds at a time. These controls apply to recordings in Local IP, Cloud ID and account mode. A known clip duration is required for seeking.
- The shaded segment shows the compressed video held in memory (up to 64 MiB). You can select a position outside this segment even before the first frame arrives. The client requests a new start time from the camera without downloading the preceding portion. Camera response time, keyframe spacing and firmware support affect how quickly and accurately the player reaches the chosen second.
- In Timeline, the player bar spans the selected interval. In Files, it spans only the original file. Switching views does not interrupt playback.

The playhead, seek index and MP4 export use the same camera clock. The client reads whole-second dates from FC/FE headers, millisecond dates from EC/EE headers and frame offsets from ED headers. The file duration shown in the list comes from the camera's directory and can differ from the last frame time.

When exact frame times are missing, the client can refine the FPS estimate using the number of 8 kHz G.711 A-law samples between video frames. Calibration needs at least two seconds of consistent audio and 12 video frames. It runs on incoming media even when playback is muted. Without a reliable estimate, the client uses the camera frame rate or the configured playback rate. Audio alone cannot establish the date or verify that the entire recording was received.

In **Files**, click the download icon on a row and choose an MP4 filename. Saving stops playback and requests the entire recording regardless of the current playhead. The client uses `DownloadStart` with the camera's file name when available. It can retry by time if the camera rejects the download or sends no usable video. Each attempt starts with a fresh file.

While a download is running, click another file's download icon to queue it. Files for the selected day are saved one at a time in the order added. Click a queue number to remove that file, **Cancel** to skip the current download, or **Clear queue** to remove all waiting files. The next download starts even if the previous one fails. Hover over the result icon for details. Closing the app cancels the active download and discards the waiting list.

For named downloads, progress compares incoming XStream bytes with the listed file size in KiB. A shortfall of 1 KiB or more fails the download. The final MP4 can differ in size because it uses a different container and AAC audio. Time-based requests use camera timestamps or a byte estimate marked with `~`. The client processes the last packet before acting on its end flag. If the device omits the flag, the client also checks size or time coverage after the stream goes idle.

The camera lists times to whole seconds. If the final packet and file size both confirm a named download, a fractional shortfall at the end is accepted without a warning only when the start time and MP4 video duration also agree within one second. Larger differences are reported with the timing details. Audio padding does not count towards video duration.

For compatible streams, PyAV writes the compressed video and AAC audio directly to a temporary MP4 beside the destination. When direct muxing is unavailable, PyAV reads temporary video and audio files and reconstructs packet timing before writing the MP4. Both paths copy the video without resizing or re-encoding and check the MP4 index before replacing the destination. Check any timing or size warnings in the sidebar. Cancellation discards temporary files and leaves an existing destination intact.

## Browse events and save images

**Events** groups alerts by date and shows the time beside each event title. Click a preview to open the full image. Two camera views can share one image. Use the download icon in the card header or **Save** in the viewer. If an event has multiple images, each has its own download icon.

Keeping the original format preserves the downloaded bytes, including the camera's original layout. Selecting PNG or JPEG converts the full-size image. The sidebar and open viewer show the result or error.

## Configuration

Edit `desktop_monitor.json` in the project folder. On first launch the Python client creates it from `desktop_monitor.example.json` if no settings exist. Only the example belongs in Git. The native Windows client uses the same working file when launched from this folder.

On upgrade the Python client migrates `desktop_monitor.local.json` once. The previous Python settings take precedence, with the Windows camera name retained for the same camera if Python used the default name. The old file is removed after the merged settings are written. A valid two-line `login.txt` is imported if the account fields are empty. The default login file is removed only after verifying the saved values. Custom login paths are left untouched.

| Setting | Purpose |
| --- | --- |
| `device_name` | Window title and camera label |
| `default_quality` | Initial `sd` or `hd` stream |
| `fast_live_start` | Defaults to `true` for the standard live profile. The first attempt opens the media channel alongside the camera queries. Retries use the original sequence. Set to `false` for cameras that need the original timing on every attempt. |
| `fast_recording_start` | Defaults to `true`. For cloud connections, shortens the first connection attempt when playing camera recordings. Set to `false` to restore the previous playback behavior. Recording lists and MP4 downloads are unchanged. |
| `fast_recording_list` | Defaults to `true`. For cloud connections, loads successive pages of the recording list over one camera connection. If the connection ends early, the client resumes at the first missing page. Set to `false` to reconnect for every page. |
| `display_mode` | `raw` for the original frame arrangement; `stacked_split` for horizontal dual-view layout |
| `playback_fps` | GUI display rate; does not change the camera's encoded frame rate |
| `window` | Initial size and `start_fullscreen` |
| `ams_base` | Optional account-service region: `eu`, `sa`, `na` or `as`; leave unset for automatic discovery |

## Connection problems

1. Confirm that the camera is powered on, has internet access and opens in the mobile app. An offline response is different from a rejected camera password.
2. For Cloud ID sign-in, check the device credentials rather than the app account credentials. If the camera reports a locked user, wait before trying again.
3. If video fails, check PyAV and codec support in the Python environment running the client. A successful login alone does not guarantee that media has arrived or can be decoded.
4. If the connection fails on another network or computer, check firewall, VPN and proxy differences. The client needs access to the vendor's HTTPS services and TCP relay connections, commonly port 6611.

Run diagnostics using the same Python environment as the GUI:

```sh
python diagnose_xmplayer.py
```

This writes `diagnostics.txt` with progress and response metadata. Each live connection probe has a 70-second limit. The report excludes credential and session-key values, but can contain local paths and network addresses.

For Cloud ID discovery or an isolated device-password login check:

```sh
python -m xmplayer.core.legacy_cli cloud-id-status
python -m xmplayer.core.legacy_cli cloud-id-login-probe
```

Status discovery does not need the camera username/password or an app account. The login probe prompts for the camera credentials, has a 60-second deadline, and closes the connection after checking authentication. Neither command starts video. Use the virtual environment's Python path in place of `python` where needed.

## Related project

[xmeye_cloud_to_rtsp](https://github.com/wire67/xmeye_cloud_to_rtsp) focuses on forwarding camera video to other applications, including MediaMTX integration. It uses Windows NetSdk DLLs. Its SDK requirements and RTSP setup apply to that project. xmplayer uses its own Python transport and local GUI playback.

## License

xmplayer is released under the [MIT License](LICENSE). Anyone may use, modify, integrate, and redistribute the code under its terms, including for internal and commercial use. Authorization to access devices or use the manufacturer's cloud services is separate.
