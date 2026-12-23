# fancontrol
Written (poorly) in python, currently a WIP

Inspired by https://github.com/sulaweyo/r710-fan-control
But i wanted something that isn't ruby, and can handle multiple kinds of BMCs, currently iDRAC 6 and Lenovo/IBM X6 X3850

## Slowing down
The fans speed up as soon as the `temp_speed` curve asks for it, but slow down gradually to avoid audible speed changes.
Two optional settings in `config.yaml` control this:

* `ramp_down_hold` (default 30): how many seconds the curve must ask for a lower speed before the fans start slowing down. The wait restarts if the curve asks for the current speed or more
* `ramp_down_rate` (default 0.5): how fast the fans then slow down, in percent per second

To follow the curve directly in both directions, set `ramp_down_hold` to 0 and `ramp_down_rate` to something large, like 1000.

## Planned features
* Detect which BMC we're talking to
* Handle errors and exceptions well and leave the BMC on the automatic fan profile if something goes wrong
* Be easily containerised
* ???
* profit
