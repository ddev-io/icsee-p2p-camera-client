from pathlib import Path
import tkinter as tk
from tkinter import messagebox, ttk

from ..config.connection import save_connection_settings
from ..config.loader import MonitorConfig
from ..core.discovery import Camera, CameraSearch


class ConnectionDialog(tk.Toplevel):
    def __init__(self, parent, config: MonitorConfig):
        super().__init__(parent)
        self.config_data = config
        self.saved_path: Path | None = None
        self._search: CameraSearch | None = None
        self._search_after: str | None = None
        self._found: list[Camera] = []
        self.title('Camera connection')
        self.configure(bg='#f4f6f8')
        self.minsize(550, 595)
        self.columnconfigure(0, weight=1)
        self.rowconfigure(0, weight=1)
        if parent.winfo_viewable():
            self.transient(parent)

        account, account_password = config.account, config.account_password
        self.mode_var = tk.StringVar(value=config.connection_mode)
        self.account_var = tk.StringVar(value=account)
        self.account_password_var = tk.StringVar(value=account_password)
        self.cloud_id_var = tk.StringVar(value=config.cloud_id or config.device_id)
        self.device_user_var = tk.StringVar(value=config.device_username)
        self.device_password_var = tk.StringVar(value=config.device_password)
        self.local_ip_var = tk.StringVar(value=config.local_ip)
        self.local_username_var = tk.StringVar(value=config.local_username)
        self.local_password_var = tk.StringVar(value=config.local_password)
        self.local_video_var = tk.StringVar(value=config.local_video)
        self.dvrip_port_var = tk.StringVar(value=config.local_dvrip_port)
        self.rtsp_port_var = tk.StringVar(value=config.local_rtsp_port)
        self.show_password_var = tk.BooleanVar(value=False)

        body = tk.Frame(self, bg='#f4f6f8', padx=26, pady=22)
        body.grid(row=0, column=0, sticky='nsew')
        tk.Label(body, text='Connect your camera', bg='#f4f6f8', fg='#18212b',
                 font=('Segoe UI Semibold', 15)).pack(anchor='w')
        choices = tk.Frame(body, bg='#f4f6f8')
        choices.pack(fill='x', pady=(16, 10))
        for value, label in (('account', 'iCSee / XM account'), ('cloud_id', 'Cloud ID'), ('local_ip', 'Local IP')):
            tk.Radiobutton(choices, text=label, value=value, variable=self.mode_var,
                           command=self._select_mode, bg='#f4f6f8', fg='#18212b',
                           activebackground='#f4f6f8', font=('Segoe UI', 10)).pack(side='left', padx=(0, 18))
        self.description_var = tk.StringVar()
        tk.Label(body, textvariable=self.description_var, bg='#f4f6f8', fg='#52606d',
                 font=('Segoe UI', 10), wraplength=450, justify='left',
                 height=3, anchor='nw').pack(fill='x', pady=(0, 10))
        self.forms = tk.Frame(body, bg='#f4f6f8')
        self.forms.pack(fill='both', expand=True)
        self.account_form = tk.Frame(self.forms, bg='#f4f6f8')
        self.cloud_id_form = tk.Frame(self.forms, bg='#f4f6f8')
        self.account_entry = self._field(self.account_form, 'Username or email', self.account_var)
        self.account_password_entry = self._field(self.account_form, 'Account password', self.account_password_var, password=True)
        self.cloud_id_entry = self._field(self.cloud_id_form, 'Cloud ID', self.cloud_id_var)
        self.device_user_entry = self._field(self.cloud_id_form, 'Camera username', self.device_user_var)
        self.device_password_entry = self._field(self.cloud_id_form, 'Camera password', self.device_password_var, password=True)
        self.local_form = tk.Frame(self.forms, bg='#f4f6f8')
        discovery = tk.Frame(self.local_form, bg='#f4f6f8')
        discovery.pack(fill='x', pady=(0, 10))
        discovery.columnconfigure(0, weight=1)
        self.search_status = tk.Label(discovery, anchor='w', bg='#f4f6f8', fg='#52606d',
                                      font=('Segoe UI', 10))
        self.search_status.grid(row=0, column=0, sticky='ew')
        self.camera_list = ttk.Combobox(discovery, state='readonly', font=('Segoe UI', 10), height=7)
        self.camera_list.bind('<<ComboboxSelected>>', self._choose_camera)
        self.camera_list.bind('<Return>', lambda _event: 'break')
        self.search_button = tk.Button(discovery, text='Find cameras', command=self._find_cameras, width=14)
        self.search_button.bind('<Return>', lambda _event: self.search_button.invoke() or 'break')
        self.search_button.grid(row=0, column=1, padx=(10, 0))
        address = tk.Frame(self.local_form, bg='#f4f6f8')
        address.pack(fill='x')
        for index, (label, variable, width) in enumerate((
            ('Camera IP address', self.local_ip_var, 21),
            ('DVRIP port', self.dvrip_port_var, 10), ('RTSP port', self.rtsp_port_var, 10),
        )):
            cell = tk.Frame(address, bg='#f4f6f8')
            cell.pack(side='left', fill='x', expand=index == 0, padx=(10 if index else 0, 0))
            entry = self._field(cell, label, variable)
            entry.configure(width=width)
            if index == 0:
                self.local_ip_entry = entry
        self._field(self.local_form, 'Camera username', self.local_username_var)
        self.local_password_entry = self._field(self.local_form, 'Camera password', self.local_password_var, password=True)
        video = tk.Frame(self.local_form, bg='#f4f6f8')
        video.pack(fill='x')
        tk.Label(video, text='Video', bg='#f4f6f8', fg='#34414d', font=('Segoe UI', 10)).pack(side='left')
        for label in ('Auto', 'DVRIP', 'RTSP'):
            tk.Radiobutton(video, text=label, value=label.lower(), variable=self.local_video_var,
                           bg='#f4f6f8', activebackground='#f4f6f8', fg='#18212b',
                           font=('Segoe UI', 10)).pack(side='left', padx=(14, 0))
        tk.Checkbutton(body, text='Show password', variable=self.show_password_var,
                       command=self._show_password, bg='#f4f6f8', fg='#34414d',
                       font=('Segoe UI', 9)).pack(anchor='w', pady=(8, 4))
        tk.Label(body, text='Sign-in details are saved on this computer.',
                 bg='#f4f6f8', fg='#52606d', font=('Segoe UI', 9)).pack(anchor='w')
        actions = tk.Frame(self, bg='#f4f6f8', padx=26, pady=18)
        actions.grid(row=1, column=0, sticky='ew')
        self.cancel_button = tk.Button(actions, text='Cancel', command=self.destroy, width=12)
        self.cancel_button.pack(side='right')
        self.save_button = tk.Button(actions, text='Continue', command=self._submit, width=12, default='active')
        self.save_button.pack(side='right', padx=(0, 8))
        self.bind('<Return>', lambda _event: self._submit())
        self.bind('<Escape>', lambda _event: self.destroy())
        self.local_form.pack(fill='x')
        self.description_var.set('Connect directly to a camera on your local network.')
        self.update_idletasks()
        self.minsize(max(550, self.winfo_reqwidth()), max(595, self.winfo_reqheight()))
        self._select_mode()

    def _field(self, parent, label, variable, password=False):
        tk.Label(parent, text=label, bg='#f4f6f8', fg='#34414d', font=('Segoe UI', 10)).pack(anchor='w')
        entry = tk.Entry(parent, textvariable=variable, bg='white', fg='#18212b',
                         insertbackground='#18212b', font=('Segoe UI', 11),
                         show='*' if password else '', relief='solid', bd=1)
        entry.pack(fill='x', pady=(5, 12), ipady=5)
        return entry

    def _select_mode(self):
        if self.mode_var.get() != 'local_ip':
            self._stop_search()
        self.account_form.pack_forget()
        self.cloud_id_form.pack_forget()
        self.local_form.pack_forget()
        if self.mode_var.get() == 'local_ip':
            self.local_form.pack(fill='x')
            self.description_var.set('Use a trusted network. Auto tries DVRIP video, then RTSP. PTZ, Archive and Camera Wi-Fi use DVRIP.')
            self.local_ip_entry.focus_set()
            self._find_cameras()
        elif self.mode_var.get() == 'cloud_id':
            self.cloud_id_form.pack(fill='x')
            self.description_var.set('Use the camera Cloud ID and its own username and password. An app account is not required.')
            self.cloud_id_entry.focus_set()
        else:
            self.account_form.pack(fill='x')
            self.description_var.set('Use the account from the iCSee or XM mobile app. The camera will be selected from your account.')
            self.account_entry.focus_set()

    def _find_cameras(self):
        if self._search is not None or self.mode_var.get() != 'local_ip':
            return
        self._found.clear()
        self.camera_list.grid_remove()
        self.search_status.grid()
        self.search_status.configure(text='Looking for cameras on this network…')
        try:
            self._search = CameraSearch()
        except OSError:
            self.search_status.configure(text='Search unavailable. Check UDP 34569.')
            return
        self.search_button.configure(state='disabled')
        self._poll_search()

    def _poll_search(self):
        self._search_after = None
        if self._search is None:
            return
        try:
            complete = self._search.poll()
        except OSError:
            self._stop_search()
            self.search_status.configure(text='Search interrupted. Retry or enter an IP.')
            return
        if not complete:
            self._search_after = self.after(80, self._poll_search)
            return
        self._found = list(self._search.cameras.values())
        self._stop_search()
        if not self._found:
            self.search_status.configure(text='No cameras found. Retry or enter an IP.')
            return
        self.search_status.grid_remove()
        self.camera_list.configure(values=[f'{c.address}:{c.dvrip_port}   {c.name}' for c in self._found])
        self.camera_list.set(f'Choose a camera ({len(self._found)} found)')
        self.camera_list.grid(row=0, column=0, sticky='ew')

    def _choose_camera(self, _event):
        index = self.camera_list.current()
        if not 0 <= index < len(self._found):
            return
        camera = self._found[index]
        same_ip = self.local_ip_var.get().strip() == camera.address
        rtsp = camera.rtsp_port or (self.rtsp_port_var.get() if same_ip else 554)
        if (not same_ip or self.dvrip_port_var.get() != str(camera.dvrip_port)
                or self.rtsp_port_var.get() != str(rtsp)):
            # A newly selected endpoint should not inherit another camera's password.
            self.local_password_var.set('')
        self.local_ip_var.set(camera.address)
        self.dvrip_port_var.set(camera.dvrip_port)
        self.rtsp_port_var.set(rtsp)
        self.local_password_entry.focus_set()

    def _stop_search(self):
        if self._search_after is not None:
            self.after_cancel(self._search_after)
            self._search_after = None
        if self._search is not None:
            self._search.close()
            self._search = None
            self.search_button.configure(state='normal')

    def destroy(self):
        self._stop_search()
        super().destroy()

    def _show_password(self):
        show = '' if self.show_password_var.get() else '*'
        self.account_password_entry.configure(show=show)
        self.device_password_entry.configure(show=show)
        self.local_password_entry.configure(show=show)

    def _submit(self):
        try:
            self.saved_path = save_connection_settings(
                self.config_data, mode=self.mode_var.get(), account=self.account_var.get(),
                account_password=self.account_password_var.get(), cloud_id=self.cloud_id_var.get(),
                device_username=self.device_user_var.get(), device_password=self.device_password_var.get(),
                local_ip=self.local_ip_var.get(), local_username=self.local_username_var.get(),
                local_password=self.local_password_var.get(), local_video=self.local_video_var.get(),
                local_dvrip_port=self.dvrip_port_var.get(), local_rtsp_port=self.rtsp_port_var.get())
        except (ValueError, OSError) as exc:
            messagebox.showerror('Connection details', str(exc), parent=self)
            return
        self.destroy()


def prompt_for_connection(config: MonitorConfig, parent=None) -> Path | None:
    root = parent
    own_root = root is None
    if own_root:
        root = tk.Tk()
        root.withdraw()
    dialog = ConnectionDialog(root, config)
    dialog.grab_set()
    root.wait_window(dialog)
    path = dialog.saved_path
    if own_root:
        root.destroy()
    return path
