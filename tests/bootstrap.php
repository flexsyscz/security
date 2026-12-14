<?php declare(strict_types=1);

require __DIR__ . '/../vendor/autoload.php';

Tester\Environment::setup();
date_default_timezone_set('Europe/Prague');


// each test process gets its own temporary directory
define('TempDir', __DIR__ . '/temp/' . getmypid());
Nette\Utils\FileSystem::delete(TempDir); // remove leftovers from a previous run with the same PID
Nette\Utils\FileSystem::createDir(TempDir);
