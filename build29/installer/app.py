#!/usr/bin/env python3
"""Build 29: read-only iPhone ADE/non-removable MDM preflight."""
import argparse, asyncio, json, queue, threading, tkinter as tk
from tkinter import ttk

def classify(cfg, profiles):
    cfg = cfg if isinstance(cfg, dict) else {}
    meta = profiles.get("ProfileMetadata", {}) if isinstance(profiles, dict) else {}
    meta = meta if isinstance(meta, dict) else {}
    supervised = cfg.get("IsSupervised") is True
    flag = cfg.get("IsMDMUnremovable", "NOT_REPORTED")
    items = []
    for ident, val in meta.items():
        val = val if isinstance(val, dict) else {}
        items.append({"identifier": str(ident), "name": str(val.get("PayloadDisplayName") or ident)})
    if not supervised:
        status = "NOT SUPERVISED"
        explanation = "Apple is not reporting this iPhone as supervised."
    elif flag is not True:
        status = "ADE REQUIRED — NOT ENABLED"
        explanation = ("The phone is supervised, but IsMDMUnremovable is not true. "
          "A manually installed profile or Windows supervision identity cannot force this. "
          "The supported route is organization-assigned Automated Device Enrollment (ADE), "
          "with the MDM enrollment profile configured as non-removable.")
    else:
        status = "APPLE INDICATOR TRUE — ADE VERIFICATION STILL REQUIRED"
        explanation = ("The device reports IsMDMUnremovable=true. This alone does not prove "
          "that the current enrollment came from ADE or that Settings will reject removal. "
          "Complete ADE assignment and activation, then verify on the iPhone.")
    return {"status":status, "supervised":supervised, "is_mdm_unremovable":flag,
            "profiles":items, "explanation":explanation, "read_only":True,
            "device_changes":False}

async def read_iphone():
    from pymobiledevice3.usbmux import list_devices
    from pymobiledevice3.lockdown import create_using_usbmux
    from pymobiledevice3.services.mobile_config import MobileConfigService
    devices = [d for d in await list_devices() if d.is_usb]
    if len(devices) != 1:
        raise RuntimeError("Connect exactly one iPhone by USB. Found %d USB Apple devices." % len(devices))
    dev = devices[0]
    client = await create_using_usbmux(serial=dev.serial, connection_type="USB", pair_timeout=75)
    try:
        values = getattr(client, "all_values", {}) or {}
        if values.get("DeviceClass") != "iPhone":
            raise RuntimeError("The connected Apple device is not an iPhone.")
        async with MobileConfigService(client) as svc:
            cfg = await svc.get_cloud_configuration()
            profiles = await svc.get_profile_list()
        result = classify(cfg, profiles)
        result["device"] = values.get("DeviceName") or "iPhone"
        result["model"] = values.get("ProductType") or "Unknown model"
        result["ios"] = getattr(client, "product_version", "Unknown")
        return result
    finally:
        close = getattr(client, "close", None)
        if close:
            try:
                r = close()
                if asyncio.iscoroutine(r): await r
            except Exception: pass

class App:
    def __init__(self):
        self.root=tk.Tk(); self.root.title("KosherGuard Build 29 — ADE Check")
        self.root.geometry("740x610"); self.root.minsize(600,500); self.root.configure(bg="#f4f7fb")
        head=tk.Frame(self.root,bg="#102341",padx=24,pady=18); head.pack(fill="x")
        tk.Label(head,text="KosherGuard",bg="#102341",fg="white",font=("Segoe UI",20,"bold")).pack(anchor="w")
        tk.Label(head,text="BUILD 29 • APPLE ADE / NON-REMOVABLE MDM CHECK",bg="#102341",fg="#c8d9ef",font=("Segoe UI",9,"bold")).pack(anchor="w")
        body=tk.Frame(self.root,bg="#f4f7fb",padx=24,pady=20); body.pack(fill="both",expand=True)
        tk.Label(body,text="Check your connected iPhone",bg="#f4f7fb",fg="#102341",font=("Segoe UI",17,"bold")).pack(anchor="w")
        tk.Label(body,text="Connect one iPhone by USB, unlock it, and tap Trust This Computer. This app only reads device information.",bg="#f4f7fb",fg="#34445a",wraplength=660,justify="left").pack(anchor="w",pady=12)
        self.btn=tk.Button(body,text="CHECK IPHONE",command=self.check,bg="#2475cf",fg="white",relief="flat",font=("Segoe UI",11,"bold"),padx=18,pady=10); self.btn.pack(anchor="w")
        self.status=tk.Label(body,text="Not connected",bg="#f4f7fb",fg="#53657d"); self.status.pack(anchor="w",pady=10)
        frame=tk.Frame(body,bg="white",bd=1,relief="solid"); frame.pack(fill="both",expand=True)
        self.out=tk.Text(frame,wrap="word",font=("Consolas",10),bg="white",fg="#1d2c42",relief="flat",padx=12,pady=12); self.out.pack(fill="both",expand=True)
        self.out.insert("1.0","Build 29 is a read-only diagnostic. It cannot make an iPhone's MDM profile non-removable. Apple requires organization-assigned Automated Device Enrollment (ADE) and an ADE enrollment profile configured as non-removable.\n\nNo profile will be installed and no device settings will be changed.")
        self.out.configure(state="disabled")
        tk.Label(self.root,text="READ ONLY • No erase • No restore • No profile install • No cloud-configuration writes",bg="#e8eef7",fg="#53657d",pady=9).pack(fill="x",side="bottom")
        self.q=queue.Queue(); self.busy=False; self.loop=asyncio.new_event_loop()
        threading.Thread(target=self.loop.run_forever,daemon=True).start()
        self.root.after(100,self.pump)
    def check(self):
        if self.busy:return
        self.busy=True; self.btn.configure(state="disabled"); self.status.configure(text="Reading iPhone over USB…")
        f=asyncio.run_coroutine_threadsafe(read_iphone(),self.loop)
        f.add_done_callback(lambda x:self.q.put(x))
    def pump(self):
        try:
            while True:
                f=self.q.get_nowait(); self.busy=False; self.btn.configure(state="normal")
                try:
                    d=f.result(); self.status.configure(text="%s • %s • iOS %s"%(d["device"],d["model"],d["ios"]))
                    lines=[d["status"],"="*58,"Supervised: "+str(d["supervised"]),"IsMDMUnremovable: "+repr(d["is_mdm_unremovable"]),"",d["explanation"],"","Profiles reported:"]
                    lines += [" • %s [%s]"%(p["name"],p["identifier"]) for p in d["profiles"]] or [" • none"]
                    lines += ["","This app does not install/remove profiles or change device settings.","Device changes made: NO"]
                    self.show("\n".join(lines))
                except Exception as e:
                    self.status.configure(text="Could not read iPhone"); self.show("CHECK FAILED\n\n%s\n\nNo device changes were made."%e)
        except queue.Empty: pass
        self.root.after(100,self.pump)
    def show(self,s):
        self.out.configure(state="normal"); self.out.delete("1.0","end"); self.out.insert("1.0",s); self.out.configure(state="disabled")
    def run(self): self.root.mainloop()

def self_test(path):
    cases=[({"IsSupervised":True,"IsMDMUnremovable":False},{},"ADE REQUIRED — NOT ENABLED"),
           ({"IsSupervised":False},{},"NOT SUPERVISED"),
           ({"IsSupervised":True,"IsMDMUnremovable":True},{},"APPLE INDICATOR TRUE — ADE VERIFICATION STILL REQUIRED")]
    for cfg,pl,want in cases: assert classify(cfg,pl)["status"]==want
    result={"passed":True,"cases":len(cases),"usb_called":False,"device_changes":False}
    with open(path,"w",encoding="utf-8") as f: json.dump(result,f,indent=2)
    print(json.dumps(result))

if __name__=="__main__":
    p=argparse.ArgumentParser(); p.add_argument("--self-test")
    a=p.parse_args()
    if a.self_test:self_test(a.self_test)
    else:App().run()
